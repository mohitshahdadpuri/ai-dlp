//! Image upload protection. OCR text and geometry never enter the browser protocol.
use anyhow::{bail, Context, Result};
use image::{ImageDecoder, ImageFormat, ImageReader, Rgb, RgbImage};
use serde_json::{json, Value};
use std::{
    fs,
    io::Cursor,
    path::Path,
    sync::{Mutex, OnceLock},
};

const MAX_BYTES: usize = 20 * 1024 * 1024;
const MAX_PIXELS: u64 = 20_000_000;
static OCR: OnceLock<Mutex<oar_ocr::oarocr::OAROCR>> = OnceLock::new();

#[derive(Debug)]
struct Region {
    start: usize,
    end: usize,
    rect: (u32, u32, u32, u32),
}

pub fn is_image(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    if matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "gif"
            | "bmp"
            | "tif"
            | "tiff"
            | "svg"
            | "avif"
            | "heic"
            | "ico"
    ) {
        return true;
    }
    use std::io::Read;
    let mut header = [0; 32];
    fs::File::open(path)
        .and_then(|mut f| f.read(&mut header))
        .ok()
        .is_some_and(|n| image::guess_format(&header[..n]).is_ok())
}

fn paint(img: &mut RgbImage, rect: (u32, u32, u32, u32)) {
    let (x0, y0, x1, y1) = rect;
    for y in y0.saturating_sub(4)..y1.saturating_add(4).min(img.height()) {
        for x in x0.saturating_sub(4)..x1.saturating_add(4).min(img.width()) {
            img.put_pixel(x, y, Rgb([0, 0, 0]));
        }
    }
}

pub fn sanitize(
    input: &Path,
    output: &Path,
    name: &str,
    policies: Option<&Value>,
    patterns: &Path,
) -> Result<(crate::SanitizeOutcome, Option<Value>)> {
    if fs::metadata(input)?.len() > MAX_BYTES as u64 {
        bail!("image exceeds 20 MiB limit");
    }
    let bytes = fs::read(input)?;
    let format = image::guess_format(&bytes).context("unsupported image encoding")?;
    if !matches!(format, ImageFormat::Png | ImageFormat::Jpeg) {
        bail!("only static PNG and JPEG images are supported");
    }
    // Reject APNG rather than inspecting only its first frame.
    if format == ImageFormat::Png {
        let mut at = 8usize;
        while at + 12 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            if &bytes[at + 4..at + 8] == b"acTL" {
                bail!("animated images are unsupported");
            }
            at = at.checked_add(len + 12).context("invalid PNG chunk")?;
        }
    }
    let mut decoder = ImageReader::with_format(Cursor::new(&bytes), format).into_decoder()?;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || w as u64 * h as u64 > MAX_PIXELS || w > 10000 || h > 10000 {
        bail!("image dimensions exceed OCR limits");
    }
    let orientation = decoder.orientation()?;
    let mut decoded = image::DynamicImage::from_decoder(decoder)?;
    decoded.apply_orientation(orientation);
    // Composite alpha onto white; the exported opaque raster is exactly what OCR sees.
    let rgba = decoded.to_rgba8();
    let mut raster = RgbImage::new(rgba.width(), rgba.height());
    for (x, y, p) in rgba.enumerate_pixels() {
        let a = p[3] as u32;
        raster.put_pixel(
            x,
            y,
            Rgb(std::array::from_fn(|i| {
                ((p[i] as u32 * a + 255 * (255 - a)) / 255) as u8
            })),
        );
    }
    if OCR.get().is_none() {
        let engine = crate::build_ocr_from_paths(
            &crate::resolve_near_exe("models/pp-ocrv5_mobile_det.onnx"),
            &crate::resolve_near_exe("models/pp-ocrv5_mobile_rec.onnx"),
            &crate::resolve_near_exe("models/ppocrv5_dict.txt"),
        )?;
        let _ = OCR.set(Mutex::new(engine));
    }
    let results = OCR
        .get()
        .context("OCR unavailable")?
        .lock()
        .map_err(|_| anyhow::anyhow!("OCR worker failed"))?
        .predict(vec![raster.clone()])
        .context("image OCR failed")?;
    let result = results
        .into_iter()
        .next()
        .context("OCR returned no result")?;
    if result.text_regions.is_empty() {
        bail!("OCR found no readable text; image requires review");
    }
    let mut text = String::new();
    let mut regions = Vec::new();
    let mut offset = 0usize;
    for r in result.text_regions {
        let (value, confidence) = r
            .text_with_confidence()
            .context("unrecognized text region")?;
        if !confidence.is_finite() || confidence < 0.85 || value.trim().is_empty() {
            bail!("OCR confidence is insufficient; image requires review");
        }
        let points = &r.bounding_box.points;
        if points.len() < 4
            || points.iter().any(|p| {
                !p.x.is_finite()
                    || !p.y.is_finite()
                    || p.x < 0.0
                    || p.y < 0.0
                    || p.x > raster.width() as f32
                    || p.y > raster.height() as f32
            })
        {
            bail!("invalid OCR geometry");
        }
        let x0 = points
            .iter()
            .map(|p| p.x)
            .fold(f32::INFINITY, f32::min)
            .floor() as u32;
        let y0 = points
            .iter()
            .map(|p| p.y)
            .fold(f32::INFINITY, f32::min)
            .floor() as u32;
        let x1 = points.iter().map(|p| p.x).fold(0.0, f32::max).ceil() as u32;
        let y1 = points.iter().map(|p| p.y).fold(0.0, f32::max).ceil() as u32;
        if x0 >= x1 || y0 >= y1 {
            bail!("empty OCR geometry");
        }
        let len = value.encode_utf16().count();
        regions.push(Region {
            start: offset,
            end: offset + len,
            rect: (x0, y0, x1, y1),
        });
        text.push_str(value);
        text.push('\n');
        offset += len + 1;
    }
    if text.len() > crate::MAX_TEXT_BYTES {
        bail!("image text exceeds policy scan limit");
    }
    let detectors = crate::text_detectors(patterns)?;
    if !detectors.skipped.is_empty() {
        bail!("image policy detectors are incomplete");
    }
    let policy_index = crate::text_scan::PolicyIndex::from_json(policies);
    let detection = crate::entity_detector().scan_patient(&text, &policy_index);
    let llm = detection.entities;
    if !matches!(llm.status.as_str(), "ok" | "disabled") {
        bail!(
            "required image LLM scan did not complete ({}{})",
            llm.status.as_str(),
            llm.error.as_deref().map(|e| format!(": {e}")).unwrap_or_default()
        );
    }
    let scan = crate::text_scan::scan_with_llm(
        &text,
        &detectors,
        &policy_index,
        crate::host_hash_salt(),
        &llm,
    );
    let mut scan = scan.json;
    if let Some(report) = detection.context {
        report.add_to_reply(&mut scan, &crate::detector_config().context, &policy_index);
    }
    let matches = scan["matches"]
        .as_array()
        .context("missing policy matches")?;
    let mut masked = std::collections::HashSet::new();
    for m in matches {
        if m["action"] == "block" {
            bail!("image blocked by sensitive-data policy");
        }
        let start = m["start"].as_u64().context("missing match start")? as usize;
        let end = m["end"].as_u64().context("missing match end")? as usize;
        let mut found = false;
        for (i, r) in regions.iter().enumerate() {
            if start < r.end && end > r.start {
                masked.insert(i);
                found = true;
            }
        }
        if !found {
            bail!("sensitive text could not be located in image");
        }
    }
    for i in &masked {
        paint(&mut raster, regions[*i].rect);
    }
    raster.save_with_format(output, ImageFormat::Png)?;
    let verified = ImageReader::open(output)?
        .with_guessed_format()?
        .decode()?
        .to_rgb8();
    if verified != raster {
        bail!("sanitized image verification failed");
    }
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("image");
    let warning_count = scan["warnings"].as_array().map_or(0, |v| v.len());
    let mut metadata = json!({
        "imageProtection": true, "scanComplete": true, "outputName": format!("{stem}-sanitized.png"),
        "mimeType": "image/png", "warningCount": warning_count,
        "engine": crate::detector_config().engine.as_str(),
    });
    if let Some(context) = scan.get_mut("context") {
        metadata["context"] = context.take();
    }
    Ok((
        crate::SanitizeOutcome {
            supported: true,
            copied: false,
            redactions: masked.len(),
            note: format!(
                "Image inspected; {} region(s) masked; {} policy warning(s)",
                masked.len(),
                warning_count
            ),
            skipped: vec![],
            // The detectors that masked something, so document-level policy
            // sees an image's findings like any other file's. An image has no
            // document category: the classifier reads document text.
            matched_detectors: {
                let mut names: Vec<String> = scan["matches"]
                    .as_array()
                    .map_or_else(Vec::new, |m| {
                        m.iter().filter_map(|x| x["pattern"].as_str().map(str::to_string)).collect()
                    });
                names.sort();
                names.dedup();
                names
            },
            document_category: None,
            document_confidence: None,
        },
        Some(metadata),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mask_covers_region_and_padding_without_touching_distant_pixels() {
        let mut img = RgbImage::from_pixel(20, 20, Rgb([255, 255, 255]));
        paint(&mut img, (5, 5, 10, 10));
        assert_eq!(img.get_pixel(1, 1), &Rgb([0, 0, 0]));
        assert_eq!(img.get_pixel(13, 13), &Rgb([0, 0, 0]));
        assert_eq!(img.get_pixel(14, 14), &Rgb([255, 255, 255]));
        paint(&mut img, (0, 0, 20, 20));
        assert!(img.pixels().all(|p| p.0 == [0, 0, 0]));
    }
}
