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
pub(crate) const MAX_PIXELS: u64 = 20_000_000;
static OCR: OnceLock<Mutex<oar_ocr::oarocr::OAROCR>> = OnceLock::new();

#[derive(Debug, Clone)]
pub(crate) struct OcrBox {
    pub(crate) text: String,
    pub(crate) confidence: f32,
    pub(crate) rect: (u32, u32, u32, u32),
}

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

pub(crate) fn paint(img: &mut RgbImage, rect: (u32, u32, u32, u32)) {
    let (x0, y0, x1, y1) = rect;
    for y in y0.saturating_sub(4)..y1.saturating_add(4).min(img.height()) {
        for x in x0.saturating_sub(4)..x1.saturating_add(4).min(img.width()) {
            img.put_pixel(x, y, Rgb([0, 0, 0]));
        }
    }
}

/// Run the shared in-process PP-OCRv5 singleton over an opaque RGB raster and
/// validate bounding-box geometry. Callers enforce their own empty/confidence
/// fail-closed policy.
pub(crate) fn ocr_raster(raster: &RgbImage) -> Result<Vec<OcrBox>> {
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
        .predict(&[raster.clone()])
        .context("image OCR failed")?;
    let result = results
        .into_iter()
        .next()
        .context("OCR returned no result")?;
    let mut boxes = Vec::with_capacity(result.text_regions.len());
    for r in result.text_regions {
        let (value, confidence) = r
            .text_with_confidence()
            .context("unrecognized text region")?;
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
        boxes.push(OcrBox {
            text: value.to_string(),
            confidence,
            rect: (x0, y0, x1, y1),
        });
    }
    Ok(boxes)
}

fn check_png_static(bytes: &[u8]) -> Result<()> {
    let mut at = 8usize;
    while at + 12 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        if &bytes[at + 4..at + 8] == b"acTL" {
            bail!("animated images are unsupported");
        }
        at = at.checked_add(len + 12).context("invalid PNG chunk")?;
    }
    Ok(())
}

fn check_webp_static(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        bail!("invalid WebP header");
    }
    let mut at = 12usize;
    while at < bytes.len() {
        if at + 8 > bytes.len() {
            bail!("truncated WebP chunk header");
        }
        let fourcc = &bytes[at..at + 4];
        let len = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        let payload_start = at.checked_add(8).context("WebP offset overflow")?;
        let payload_end = payload_start.checked_add(len).context("WebP chunk overflow")?;
        if payload_end > bytes.len() {
            bail!("truncated WebP chunk payload");
        }
        if fourcc == b"VP8X" {
            if len < 1 {
                bail!("invalid WebP VP8X chunk");
            }
            if (bytes[payload_start] & 0x02) != 0 {
                bail!("animated WebP images are unsupported");
            }
        } else if matches!(fourcc, b"ANIM" | b"ANMF") {
            bail!("animated WebP images are unsupported");
        }
        let padded = len.checked_add(len & 1).context("WebP padding overflow")?;
        at = payload_start.checked_add(padded).context("WebP next chunk overflow")?;
    }
    let decoder = image::codecs::webp::WebPDecoder::new(Cursor::new(bytes))
        .context("failed to inspect WebP image")?;
    if decoder.has_animation() {
        bail!("animated WebP images are unsupported");
    }
    Ok(())
}

fn check_gif_static(bytes: &[u8]) -> Result<()> {
    use image::AnimationDecoder;
    let mut decoder = image::codecs::gif::GifDecoder::new(Cursor::new(bytes))
        .context("failed to inspect GIF image")?;
    let (w, h) = decoder.dimensions();
    if w == 0 || h == 0 || w as u64 * h as u64 > MAX_PIXELS || w > 10000 || h > 10000 {
        bail!("image dimensions exceed OCR limits");
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(10_000);
    limits.max_image_height = Some(10_000);
    limits.max_alloc = Some(MAX_PIXELS * 8);
    decoder
        .set_limits(limits)
        .context("GIF image exceeds decoding limits")?;
    let mut frames = decoder.into_frames();
    match frames.next() {
        Some(Ok(_)) => {}
        Some(Err(e)) => return Err(e).context("failed to decode GIF frame"),
        None => bail!("GIF image contains no frames"),
    }
    if frames.next().is_some() {
        bail!("animated GIF images are unsupported");
    }
    Ok(())
}

fn check_tiff_single_page(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 8 {
        bail!("invalid TIFF header");
    }
    let le = match &bytes[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => bail!("invalid TIFF byte order"),
    };
    let read_u16 = |off: usize| -> Result<u16> {
        let slice = bytes.get(off..off + 2).context("truncated TIFF u16")?;
        let arr: [u8; 2] = slice.try_into().unwrap();
        Ok(if le { u16::from_le_bytes(arr) } else { u16::from_be_bytes(arr) })
    };
    let read_u32 = |off: usize| -> Result<u32> {
        let slice = bytes.get(off..off + 4).context("truncated TIFF u32")?;
        let arr: [u8; 4] = slice.try_into().unwrap();
        Ok(if le { u32::from_le_bytes(arr) } else { u32::from_be_bytes(arr) })
    };
    match read_u16(2)? {
        42 => {}
        43 => bail!("BigTIFF images are unsupported"),
        _ => bail!("invalid TIFF magic number"),
    }
    let ifd_offset = read_u32(4)? as usize;
    if ifd_offset == 0 {
        bail!("TIFF image contains no IFD");
    }
    let entry_count = read_u16(ifd_offset)? as usize;
    let entries_start = ifd_offset.checked_add(2).context("TIFF IFD overflow")?;
    let entries_len = entry_count.checked_mul(12).context("TIFF IFD entry overflow")?;
    let next_ifd_ptr = entries_start
        .checked_add(entries_len)
        .context("TIFF IFD table overflow")?;
    if next_ifd_ptr.checked_add(4).context("TIFF IFD tail overflow")? > bytes.len() {
        bail!("truncated TIFF IFD table");
    }
    for i in 0..entry_count {
        let tag = read_u16(entries_start + i * 12)?;
        // SubIFDs (0x014A) can embed extra pages/images invisible to single-page decoders.
        if tag == 0x014A {
            bail!("TIFF images with SubIFDs are unsupported");
        }
    }
    let next_ifd = read_u32(next_ifd_ptr)?;
    if next_ifd != 0 {
        bail!("multi-page TIFF images are unsupported");
    }
    Ok(())
}

fn validate_and_decode(bytes: &[u8]) -> Result<RgbImage> {
    let format = image::guess_format(bytes).context("unsupported image encoding")?;
    if !matches!(
        format,
        ImageFormat::Png
            | ImageFormat::Jpeg
            | ImageFormat::WebP
            | ImageFormat::Tiff
            | ImageFormat::Bmp
            | ImageFormat::Gif
    ) {
        bail!("only static PNG, JPEG, WebP, TIFF, BMP, and GIF images are supported");
    }
    // Reject animated / multi-page containers rather than inspecting only frame/page 0.
    match format {
        ImageFormat::Png => check_png_static(bytes)?,
        ImageFormat::WebP => check_webp_static(bytes)?,
        ImageFormat::Gif => check_gif_static(bytes)?,
        ImageFormat::Tiff => check_tiff_single_page(bytes)?,
        _ => {}
    }
    let mut decoder = ImageReader::with_format(Cursor::new(bytes), format).into_decoder()?;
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
    Ok(raster)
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
    let mut raster = validate_and_decode(&bytes)?;
    let ocr_boxes = ocr_raster(&raster)?;
    if ocr_boxes.is_empty() {
        bail!("OCR found no readable text; image requires review");
    }
    let mut text = String::new();
    let mut regions = Vec::new();
    let mut offset = 0usize;
    for b in ocr_boxes {
        if !b.confidence.is_finite() || b.confidence < 0.85 || b.text.trim().is_empty() {
            bail!("OCR confidence is insufficient; image requires review");
        }
        let len = b.text.encode_utf16().count();
        regions.push(Region {
            start: offset,
            end: offset + len,
            rect: b.rect,
        });
        text.push_str(&b.text);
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

    fn encode_image(img: &RgbImage, format: ImageFormat) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, format).unwrap();
        buf.into_inner()
    }

    fn build_two_page_tiff_bytes() -> Vec<u8> {
        // Minimal valid little-endian classic TIFF with two chained IFDs.
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset
        // IFD0: 0 entries, next IFD at offset 14
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&14u32.to_le_bytes());
        // IFD1: 0 entries, next IFD = 0
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    fn build_tiff_with_subifds() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset
        out.extend_from_slice(&1u16.to_le_bytes()); // 1 entry
        // Tag 0x014A (SubIFDs), type LONG (4), count 1, value 0
        out.extend_from_slice(&0x014Au16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0
        out
    }

    fn build_animated_webp_bytes() -> Vec<u8> {
        // RIFF/WEBP with VP8X chunk having animation bit (0x02) set and an ANIM chunk.
        let mut payload = Vec::new();
        payload.extend_from_slice(b"WEBP");
        payload.extend_from_slice(b"VP8X");
        payload.extend_from_slice(&10u32.to_le_bytes());
        let mut vp8x = [0u8; 10];
        vp8x[0] = 0x02; // animation flag
        payload.extend_from_slice(&vp8x);
        payload.extend_from_slice(b"ANIM");
        payload.extend_from_slice(&6u32.to_le_bytes());
        payload.extend_from_slice(&[0u8; 6]);
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    fn build_animated_gif_bytes() -> Vec<u8> {
        use image::codecs::gif::GifEncoder;
        use image::{Delay, Frame, RgbaImage};
        let mut buf = Vec::new();
        {
            let mut enc = GifEncoder::new(&mut buf);
            let f1 = Frame::from_parts(
                RgbaImage::from_pixel(2, 2, image::Rgba([255, 0, 0, 255])),
                0,
                0,
                Delay::from_numer_denom_ms(100, 1),
            );
            let f2 = Frame::from_parts(
                RgbaImage::from_pixel(2, 2, image::Rgba([0, 0, 255, 255])),
                0,
                0,
                Delay::from_numer_denom_ms(100, 1),
            );
            enc.encode_frames([f1, f2]).unwrap();
        }
        buf
    }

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

    #[test]
    fn static_formats_decode_cleanly() {
        let img = RgbImage::from_pixel(4, 4, Rgb([10, 20, 30]));
        for fmt in [
            ImageFormat::Png,
            ImageFormat::Jpeg,
            ImageFormat::WebP,
            ImageFormat::Tiff,
            ImageFormat::Bmp,
            ImageFormat::Gif,
        ] {
            let bytes = encode_image(&img, fmt);
            let decoded = validate_and_decode(&bytes)
                .unwrap_or_else(|e| panic!("static {fmt:?} should decode: {e:#}"));
            assert_eq!(decoded.dimensions(), (4, 4));
        }
    }

    #[test]
    fn animated_and_multipage_images_fail_closed() {
        // Animated GIF
        let err = validate_and_decode(&build_animated_gif_bytes()).unwrap_err();
        assert!(err.to_string().contains("animated GIF"), "{err:#}");

        // Animated WebP
        let err = validate_and_decode(&build_animated_webp_bytes()).unwrap_err();
        assert!(err.to_string().contains("animated WebP"), "{err:#}");

        // Multi-page TIFF
        let err = validate_and_decode(&build_two_page_tiff_bytes()).unwrap_err();
        assert!(err.to_string().contains("multi-page TIFF"), "{err:#}");

        // TIFF with SubIFDs
        let err = validate_and_decode(&build_tiff_with_subifds()).unwrap_err();
        assert!(err.to_string().contains("SubIFDs"), "{err:#}");

        // APNG (PNG containing an acTL chunk before IEND)
        let img = RgbImage::from_pixel(2, 2, Rgb([255, 255, 255]));
        let mut apng = encode_image(&img, ImageFormat::Png);
        let insert_at = apng.len() - 12; // before IEND
        let mut actl = Vec::new();
        actl.extend_from_slice(&8u32.to_be_bytes());
        actl.extend_from_slice(b"acTL");
        actl.extend_from_slice(&2u32.to_be_bytes()); // num_frames
        actl.extend_from_slice(&0u32.to_be_bytes()); // num_plays
        actl.extend_from_slice(&0u32.to_be_bytes()); // dummy CRC (not checked before rejection)
        apng.splice(insert_at..insert_at, actl);
        let err = validate_and_decode(&apng).unwrap_err();
        assert!(err.to_string().contains("animated"), "{err:#}");
    }
}
