//! Pure-Rust scanned-PDF rasterization and OCR box redaction powered by `hayro`.
//!
//! Zero external binaries (`pdftoppm`) and zero dynamic libraries (`pdfium`).
//! Pages are rasterized in-process with bounded DPI, pixel, and page caps into
//! opaque `RgbImage` frames, OCR'd via the shared `image_scan::ocr_raster()`
//! PP-OCRv5 singleton, black-box masked with `image_scan::paint()`, and written
//! back as a flattened image-only PDF via `lopdf` (Info/XMP metadata stripped).

use anyhow::{bail, Context, Result};
use hayro::hayro_interpret::InterpreterSettings;
use hayro::hayro_syntax::Pdf;
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::vello_cpu::Pixmap;
use hayro::{PixmapSettings, RenderCache, RenderSettings};
use image::{Rgb, RgbImage};
use lopdf::{dictionary, Document, Object, ObjectId, Stream};
use std::fs;
use std::path::Path;
use std::sync::Arc;

use crate::image_scan;
use crate::{collect_spans, push_unique_detectors, PatternSet, RedactMode, SanitizeOutcome};

pub(crate) const DEFAULT_DPI: f32 = 200.0;
pub(crate) const MAX_PDF_PAGES: usize = 50;
pub(crate) const MAX_PDF_BYTES: u64 = 50 * 1024 * 1024;
pub(crate) const MAX_PAGE_DIM: u32 = 10_000;
pub(crate) const MIN_OCR_CONFIDENCE: f32 = 0.85;

/// One rasterized PDF page together with its original point dimensions.
#[derive(Debug)]
pub(crate) struct RenderedPage {
    pub(crate) page_number: usize,
    pub(crate) width_pt: f32,
    pub(crate) height_pt: f32,
    pub(crate) image: RgbImage,
}

/// Runtime toggle for scanned-PDF OCR redaction inside `sanitize_pdf_file()`.
///
/// Precedence:
/// 1. `AIDLP_PDF_OCR` environment variable (`1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`)
/// 2. `aidlp-host.json` -> `pdfOcr.enabled` (boolean)
/// 3. Default `false` (fail-closed refusal until opted in / validated on client PDFs)
pub(crate) fn scanned_pdf_ocr_enabled() -> bool {
    if let Ok(raw) = std::env::var("AIDLP_PDF_OCR") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => return true,
            "0" | "false" | "no" | "off" => return false,
            _ => {}
        }
    }
    crate::host_config()
        .get("pdfOcr")
        .and_then(|s| s.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Compute a safe rasterization scale (`points -> pixels`) bounded by
/// `max_dim`, `max_pixels`, and `u16::MAX` (required by `hayro::render`).
pub(crate) fn compute_safe_scale(
    width_pt: f32,
    height_pt: f32,
    dpi: f32,
    max_dim: u32,
    max_pixels: u64,
) -> Result<f32> {
    if !width_pt.is_finite() || !height_pt.is_finite() || width_pt <= 0.0 || height_pt <= 0.0 {
        bail!("invalid PDF page dimensions ({width_pt} x {height_pt} pt)");
    }
    if !dpi.is_finite() || dpi <= 0.0 {
        bail!("invalid rasterization DPI ({dpi})");
    }
    let mut scale = dpi / 72.0;
    let dim_cap = max_dim.min(u16::MAX as u32) as f32;
    let max_scale_w = dim_cap / width_pt;
    let max_scale_h = dim_cap / height_pt;
    scale = scale.min(max_scale_w).min(max_scale_h);

    let est_pixels = (width_pt as f64 * scale as f64) * (height_pt as f64 * scale as f64);
    if est_pixels > max_pixels as f64 {
        scale = (scale as f64 * (max_pixels as f64 / est_pixels).sqrt()) as f32;
    }
    // Ensure rounded/truncated dimensions stay strictly positive and within limits.
    let w = (width_pt * scale).floor();
    let h = (height_pt * scale).floor();
    if w < 1.0 || h < 1.0 {
        bail!("PDF page aspect ratio exceeds safe rasterization bounds");
    }
    Ok(scale)
}

/// Convert a `hayro` premultiplied RGBA `Pixmap` into an opaque `RgbImage`,
/// compositing any non-opaque pixel onto white.
pub(crate) fn pixmap_to_rgb(pixmap: &Pixmap) -> RgbImage {
    let w = pixmap.width() as u32;
    let h = pixmap.height() as u32;
    let data = pixmap.data();
    let mut out = RgbImage::new(w, h);
    for (i, px) in out.pixels_mut().enumerate() {
        let p = data[i];
        let inv_a = 255u16.saturating_sub(p.a as u16);
        let r = (p.r as u16 + inv_a).min(255) as u8;
        let g = (p.g as u16 + inv_a).min(255) as u8;
        let b = (p.b as u16 + inv_a).min(255) as u8;
        *px = Rgb([r, g, b]);
    }
    out
}

/// Rasterize PDF bytes into opaque RGB images via pure-Rust `hayro`.
pub(crate) fn rasterize_pdf_bytes(
    bytes: &[u8],
    dpi: f32,
    max_pages: usize,
) -> Result<Vec<RenderedPage>> {
    if bytes.is_empty() {
        bail!("PDF file is empty");
    }
    let pdf = Pdf::new(Arc::new(bytes.to_vec()))
        .map_err(|e| anyhow::anyhow!("hayro could not parse PDF: {e:?}"))?;
    let pages = pdf.pages();
    if pages.is_empty() {
        bail!("PDF contains no pages");
    }
    if pages.len() > max_pages {
        bail!(
            "PDF has {} pages, exceeding the OCR page cap of {}",
            pages.len(),
            max_pages
        );
    }

    let cache = RenderCache::new();
    let interpreter_settings = InterpreterSettings::default();
    let render_settings = RenderSettings::default();
    let mut rendered = Vec::with_capacity(pages.len());

    for (idx, page) in pages.iter().enumerate() {
        let (width_pt, height_pt) = page.render_dimensions();
        let scale = compute_safe_scale(
            width_pt,
            height_pt,
            dpi,
            MAX_PAGE_DIM,
            image_scan::MAX_PIXELS,
        )
        .with_context(|| format!("PDF page {}", idx + 1))?;
        let pixmap = hayro::render(
            page,
            &cache,
            &interpreter_settings,
            &render_settings,
            &PixmapSettings {
                x_scale: scale,
                y_scale: scale,
                bg_color: WHITE,
            },
        );
        if pixmap.width() == 0 || pixmap.height() == 0 {
            bail!("hayro rendered empty bitmap for PDF page {}", idx + 1);
        }
        rendered.push(RenderedPage {
            page_number: idx + 1,
            width_pt,
            height_pt,
            image: pixmap_to_rgb(&pixmap),
        });
    }
    Ok(rendered)
}

/// Read and rasterize a PDF file from disk with size and page caps.
pub(crate) fn rasterize_pdf_pages(
    path: &Path,
    dpi: f32,
    max_pages: usize,
) -> Result<Vec<RenderedPage>> {
    let meta = fs::metadata(path).with_context(|| format!("stat '{}'", path.display()))?;
    if meta.len() > MAX_PDF_BYTES {
        bail!(
            "PDF exceeds {} MiB OCR size limit",
            MAX_PDF_BYTES / (1024 * 1024)
        );
    }
    let bytes = fs::read(path).with_context(|| format!("read '{}'", path.display()))?;
    rasterize_pdf_bytes(&bytes, dpi, max_pages)
}

/// True when an image is essentially blank white (no visible ink/content).
fn is_page_blank(img: &RgbImage) -> bool {
    img.pixels()
        .all(|p| p.0[0] >= 250 && p.0[1] >= 250 && p.0[2] >= 250)
}

/// Write a flattened image-only PDF with no text operators and no Info/XMP metadata.
pub(crate) fn write_flattened_image_pdf(pages: &[RenderedPage], output: &Path) -> Result<()> {
    if pages.is_empty() {
        bail!("cannot write empty PDF");
    }
    let mut doc = Document::with_version("1.4");
    let pages_id = doc.new_object_id();
    let mut kids: Vec<Object> = Vec::with_capacity(pages.len());

    for page in pages {
        let w_px = page.image.width();
        let h_px = page.image.height();
        let mut img_stream = Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => w_px as i64,
                "Height" => h_px as i64,
                "ColorSpace" => "DeviceRGB",
                "BitsPerComponent" => 8i64,
            },
            page.image.as_raw().clone(),
        );
        img_stream
            .compress()
            .context("compress rasterized PDF page stream")?;
        let img_id: ObjectId = doc.add_object(img_stream);

        let content_bytes = format!(
            "q {:.4} 0 0 {:.4} 0 0 cm /Im1 Do Q",
            page.width_pt, page.height_pt
        )
        .into_bytes();
        let content_id = doc.add_object(Stream::new(dictionary! {}, content_bytes));

        let resources = dictionary! {
            "XObject" => dictionary! {
                "Im1" => img_id,
            },
        };
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![
                0.into(),
                0.into(),
                Object::Real(page.width_pt.into()),
                Object::Real(page.height_pt.into()),
            ],
            "Resources" => resources,
            "Contents" => content_id,
        });
        kids.push(page_id.into());
    }

    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => pages.len() as i64,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    // Explicitly omit Info/Metadata so no source document metadata leaks.
    doc.trailer.remove(b"Info");
    doc.save(output)
        .map_err(|e| anyhow::anyhow!("save flattened scanned PDF: {e}"))?;
    Ok(())
}

/// Core scanned-PDF OCR redaction loop parameterized over the OCR callback so
/// unit tests can verify redaction, blank-page handling, low-confidence
/// fail-closed behavior, and flattened PDF output without requiring ONNX model
/// files at test time.
fn sanitize_scanned_pdf_with_ocr<F>(
    input: &Path,
    output: &Path,
    ps: &PatternSet,
    _mode: RedactMode,
    _mask_char: char,
    include_keywords: bool,
    mut ocr_fn: F,
) -> Result<SanitizeOutcome>
where
    F: FnMut(&RgbImage) -> Result<Vec<image_scan::OcrBox>>,
{
    let mut pages = rasterize_pdf_pages(input, DEFAULT_DPI, MAX_PDF_PAGES)?;
    let expected_pages = pages.len();
    let mut total_masked = 0usize;
    let mut matched_detectors = Vec::new();
    let mut sample_text = String::new();

    for page in &mut pages {
        let boxes = ocr_fn(&page.image)
            .with_context(|| format!("OCR failed on PDF page {}", page.page_number))?;
        if boxes.is_empty() {
            if !is_page_blank(&page.image) {
                bail!(
                    "OCR found no readable text on PDF page {}; refusing (fail-closed)",
                    page.page_number
                );
            }
            continue;
        }

        let mut text = String::new();
        let mut ranges: Vec<(usize, usize, (u32, u32, u32, u32))> = Vec::with_capacity(boxes.len());
        for b in &boxes {
            if !b.confidence.is_finite()
                || b.confidence < MIN_OCR_CONFIDENCE
                || b.text.trim().is_empty()
            {
                bail!(
                    "OCR confidence is insufficient on PDF page {}; refusing (fail-closed)",
                    page.page_number
                );
            }
            let start = text.len();
            text.push_str(&b.text);
            let end = text.len();
            text.push('\n');
            ranges.push((start, end, b.rect));
        }

        if sample_text.len() < 4096 {
            let take = (4096 - sample_text.len()).min(text.len());
            let mut end = take;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            sample_text.push_str(&text[..end]);
        }

        let spans = collect_spans(&text, ps, include_keywords);
        if spans.is_empty() {
            continue;
        }

        let mut masked_indices = std::collections::HashSet::new();
        let mut cursor = 0usize;
        for sp in spans {
            if sp.start < cursor {
                continue;
            }
            cursor = sp.end;
            let mut hit_box = false;
            for (i, (r_start, r_end, _)) in ranges.iter().enumerate() {
                if sp.start < *r_end && sp.end > *r_start {
                    masked_indices.insert(i);
                    hit_box = true;
                }
            }
            if !hit_box {
                bail!(
                    "sensitive text could not be located on PDF page {}; refusing (fail-closed)",
                    page.page_number
                );
            }
            push_unique_detectors(&mut matched_detectors, &[sp.detector]);
        }

        for idx in &masked_indices {
            image_scan::paint(&mut page.image, ranges[*idx].2);
        }
        total_masked += masked_indices.len();
    }

    write_flattened_image_pdf(&pages, output)?;

    // Verify: output must load cleanly with exact page count and zero text layer.
    let verify_doc = Document::load(output).map_err(|e| {
        let _ = fs::remove_file(output);
        anyhow::anyhow!("flattened PDF verification failed to reload: {e}")
    })?;
    if verify_doc.get_pages().len() != expected_pages {
        let _ = fs::remove_file(output);
        bail!("flattened PDF verification failed: page count mismatch");
    }
    let verified_text = crate::pdf_text_via_lopdf(output).unwrap_or_default();
    if verified_text.chars().any(|c| !c.is_whitespace()) {
        let _ = fs::remove_file(output);
        bail!("flattened PDF verification failed: unexpected text layer survived");
    }

    let clf = crate::classify_text_for_host(&sample_text);
    Ok(SanitizeOutcome {
        supported: true,
        copied: false,
        redactions: total_masked,
        note: format!(
            "Scanned PDF rasterized via hayro ({expected_pages} page(s)), OCR-inspected, \
             {total_masked} region(s) black-box masked, flattened to image-only PDF \
             (metadata stripped)."
        ),
        skipped: Vec::new(),
        matched_detectors,
        document_category: clf.as_ref().map(|(c, _)| c.clone()),
        document_confidence: clf.as_ref().map(|(_, s)| *s),
    })
}

/// Rasterize, OCR, mask, flatten, and verify a scanned/image-only PDF using
/// pure-Rust `hayro` and the shared `image_scan::ocr_raster()` PP-OCRv5 singleton.
pub(crate) fn sanitize_scanned_pdf(
    input: &Path,
    output: &Path,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> Result<SanitizeOutcome> {
    sanitize_scanned_pdf_with_ocr(
        input,
        output,
        ps,
        mode,
        mask_char,
        include_keywords,
        image_scan::ocr_raster,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RegexPattern;
    use regex::{Regex, RegexSet};

    fn test_patterns() -> PatternSet {
        let raw = [("PAN", "PAN", r"\b([A-Z]{5}\d{4}[A-Z])\b")];
        let patterns: Vec<RegexPattern> = raw
            .iter()
            .map(|(l, d, p)| RegexPattern {
                label: l.to_string(),
                detector: d.to_string(),
                re: Regex::new(p).unwrap(),
                value_group: false,
                validator: None,
                min_entropy: None,
                opt_in: false,
            })
            .collect();
        let set = RegexSet::new(patterns.iter().map(|p| p.re.as_str())).unwrap();
        PatternSet {
            set,
            patterns,
            keyword_patterns: Vec::new(),
        }
    }

    /// Synthesize a 1-page PDF containing a solid dark-blue embedded RGB image
    /// so `hayro` renders real non-blank pixels without needing external fixtures.
    fn build_synthetic_image_pdf(path: &Path, w_pt: f32, h_pt: f32) {
        let img_w = 20u32;
        let img_h = 10u32;
        let mut raw = Vec::with_capacity((img_w * img_h * 3) as usize);
        for _ in 0..(img_w * img_h) {
            raw.extend_from_slice(&[20, 60, 180]);
        }
        let page = RenderedPage {
            page_number: 1,
            width_pt: w_pt,
            height_pt: h_pt,
            image: RgbImage::from_raw(img_w, img_h, raw).unwrap(),
        };
        write_flattened_image_pdf(&[page], path).unwrap();
    }

    /// Synthesize a 1-page PDF containing vector text drawn with Helvetica (Base-14)
    /// to verify `hayro`'s `embed-fonts` feature renders real glyphs.
    fn build_synthetic_text_pdf(path: &Path, line: &str) {
        let mut doc = Document::with_version("1.4");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let content_bytes = format!("BT /F1 24 Tf 36 120 Td ({line}) Tj ET").into_bytes();
        let content_id = doc.add_object(Stream::new(dictionary! {}, content_bytes));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 400.into(), 200.into()],
            "Resources" => dictionary! {
                "Font" => dictionary! {
                    "F1" => font_id,
                },
            },
            "Contents" => content_id,
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1i64,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        doc.save(path).unwrap();
    }

    #[test]
    fn compute_safe_scale_clamps_giant_pages_and_rejects_invalid_inputs() {
        // Normal Letter page at 200 DPI -> ~2.7778 scale.
        let s = compute_safe_scale(612.0, 792.0, 200.0, MAX_PAGE_DIM, image_scan::MAX_PIXELS)
            .unwrap();
        assert!((s - (200.0 / 72.0)).abs() < 1e-4, "scale={s}");

        // Huge poster page gets clamped below MAX_PAGE_PIXELS and MAX_PAGE_DIM.
        let s_huge =
            compute_safe_scale(5000.0, 5000.0, 200.0, MAX_PAGE_DIM, image_scan::MAX_PIXELS)
                .unwrap();
        let w = 5000.0 * s_huge;
        let h = 5000.0 * s_huge;
        assert!(w <= MAX_PAGE_DIM as f32 && h <= MAX_PAGE_DIM as f32);
        assert!((w as f64 * h as f64) <= image_scan::MAX_PIXELS as f64 + 1.0);

        assert!(compute_safe_scale(0.0, 100.0, 200.0, MAX_PAGE_DIM, image_scan::MAX_PIXELS).is_err());
        assert!(compute_safe_scale(f32::NAN, 100.0, 200.0, MAX_PAGE_DIM, image_scan::MAX_PIXELS).is_err());
        assert!(compute_safe_scale(100.0, 100.0, -72.0, MAX_PAGE_DIM, image_scan::MAX_PIXELS).is_err());
    }

    #[test]
    fn hayro_rasterizes_synthetic_image_and_vector_text_pdfs() {
        let dir = std::env::temp_dir();
        let img_pdf = dir.join(format!("aidlp_hayro_img_{}.pdf", crate::uuid_simple()));
        let txt_pdf = dir.join(format!("aidlp_hayro_txt_{}.pdf", crate::uuid_simple()));
        build_synthetic_image_pdf(&img_pdf, 144.0, 72.0);
        build_synthetic_text_pdf(&txt_pdf, "PAN ABCDE1234F");

        let img_pages = rasterize_pdf_pages(&img_pdf, 72.0, MAX_PDF_PAGES).unwrap();
        assert_eq!(img_pages.len(), 1);
        assert_eq!(img_pages[0].image.dimensions(), (144, 72));
        let px = img_pages[0].image.get_pixel(72, 36).0;
        assert!(px[2] > px[0] && px[2] > 120, "expected blue rendered pixel, got {px:?}");

        let txt_pages = rasterize_pdf_pages(&txt_pdf, 100.0, MAX_PDF_PAGES).unwrap();
        assert_eq!(txt_pages.len(), 1);
        let has_dark_glyph_ink = txt_pages[0]
            .image
            .pixels()
            .any(|p| p.0[0] < 100 && p.0[1] < 100 && p.0[2] < 100);
        assert!(has_dark_glyph_ink, "expected Base-14 Helvetica glyphs to render dark ink");

        let _ = fs::remove_file(&img_pdf);
        let _ = fs::remove_file(&txt_pdf);
    }

    #[test]
    fn hayro_enforces_page_cap() {
        let dir = std::env::temp_dir();
        let pdf = dir.join(format!("aidlp_hayro_cap_{}.pdf", crate::uuid_simple()));
        let pages: Vec<RenderedPage> = (1..=3)
            .map(|n| RenderedPage {
                page_number: n,
                width_pt: 72.0,
                height_pt: 72.0,
                image: RgbImage::from_pixel(4, 4, Rgb([255, 255, 255])),
            })
            .collect();
        write_flattened_image_pdf(&pages, &pdf).unwrap();
        let err = rasterize_pdf_pages(&pdf, 72.0, 2).unwrap_err();
        let _ = fs::remove_file(&pdf);
        assert!(err.to_string().contains("page cap"), "{err:#}");
    }

    #[test]
    fn scanned_pdf_redaction_paints_boxes_flattens_and_strips_text_layer() {
        let dir = std::env::temp_dir();
        let input = dir.join(format!("aidlp_scan_in_{}.pdf", crate::uuid_simple()));
        let output = dir.join(format!("aidlp_scan_out_{}.pdf", crate::uuid_simple()));
        build_synthetic_text_pdf(&input, "PAN ABCDE1234F");

        let outcome = sanitize_scanned_pdf_with_ocr(
            &input,
            &output,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
            |_img| {
                Ok(vec![image_scan::OcrBox {
                    text: "PAN ABCDE1234F".to_string(),
                    confidence: 0.96,
                    rect: (20, 20, 80, 60),
                }])
            },
        )
        .unwrap();

        assert!(outcome.supported);
        assert_eq!(outcome.redactions, 1);
        assert_eq!(outcome.matched_detectors, vec!["PAN"]);

        // Output must have NO extractable text layer and NO Info dictionary.
        let text_after = crate::pdf_text_via_lopdf(&output).unwrap();
        assert!(text_after.trim().is_empty(), "expected empty text layer, got {text_after:?}");
        let doc = Document::load(&output).unwrap();
        assert!(doc.trailer.get(b"Info").is_err(), "Info dict should be stripped");

        // Re-rasterizing output via hayro must show the painted black box.
        let re = rasterize_pdf_pages(&output, DEFAULT_DPI, MAX_PDF_PAGES).unwrap();
        assert_eq!(re.len(), 1);
        let center = re[0].image.get_pixel(50, 40).0;
        assert!(
            center[0] < 10 && center[1] < 10 && center[2] < 10,
            "expected black-box mask at (50,40), got {center:?}"
        );

        let _ = fs::remove_file(&input);
        let _ = fs::remove_file(&output);
    }

    #[test]
    fn scanned_pdf_redaction_fails_closed_on_low_confidence_and_unreadable_pages() {
        let dir = std::env::temp_dir();
        let input = dir.join(format!("aidlp_scan_fc_{}.pdf", crate::uuid_simple()));
        let output = dir.join(format!("aidlp_scan_fc_out_{}.pdf", crate::uuid_simple()));
        build_synthetic_image_pdf(&input, 72.0, 72.0);

        let err_low = sanitize_scanned_pdf_with_ocr(
            &input,
            &output,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
            |_img| {
                Ok(vec![image_scan::OcrBox {
                    text: "PAN ABCDE1234F".to_string(),
                    confidence: 0.72,
                    rect: (5, 5, 20, 20),
                }])
            },
        )
        .unwrap_err();
        assert!(err_low.to_string().contains("confidence"), "{err_low:#}");
        assert!(!output.exists());

        let err_empty = sanitize_scanned_pdf_with_ocr(
            &input,
            &output,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
            |_img| Ok(vec![]),
        )
        .unwrap_err();
        assert!(err_empty.to_string().contains("no readable text"), "{err_empty:#}");
        assert!(!output.exists());

        let _ = fs::remove_file(&input);
    }

    #[test]
    fn sample_scanned_pdf_fixture_rasterizes_via_hayro() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("files/sample-scanned.pdf");
        if !fixture.exists() {
            return;
        }
        let pages = rasterize_pdf_pages(&fixture, 150.0, MAX_PDF_PAGES).unwrap();
        assert!(!pages.is_empty(), "expected at least one rasterized page");
        for p in &pages {
            assert!(p.image.width() > 0 && p.image.height() > 0);
            assert!(!is_page_blank(&p.image), "sample-scanned.pdf page {} rendered blank", p.page_number);
        }
    }
}
