//! Streaming OOXML paragraph run-merging redactor powered by `quick-xml`.
//!
//! Microsoft Office formats split visible strings across multiple formatting
//! runs (`<w:t>`, `<a:t>`, `<r><t>`), tracked deletions (`<w:delText>`), field
//! instructions (`<w:instrText>` / `<w:fldSimple>`), and numeric/named XML
//! character references (`&#x41;`, `&amp;`). Redacting one raw text node at a
//! time lets split values slip through.
//!
//! This module buffers events for one paragraph/shared-string item at a time,
//! decodes text + XML entities into a single logical string, runs the shared
//! `PatternSet` span detector across the merged text, and maps every hit back
//! onto its exact source run event(s) — preserving XML declarations,
//! namespaces, formatting tags, and attributes while escaping rewritten text.
//! Phonetic `<rPh>` runs in XLSX `xl/sharedStrings.xml` are explicitly skipped.

use anyhow::{Context, Result};
use quick_xml::events::{BytesCData, BytesRef, BytesStart, BytesText, Event};
use quick_xml::reader::Reader;
use quick_xml::writer::Writer;
use std::io::Cursor;

use crate::{collect_spans, push_unique_detectors, redact_value, sanitize_text_with_detectors, PatternSet, RedactMode};

/// Which OOXML run-merging profile applies to a package part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OoxmlRunKind {
    /// WordprocessingML parts (`word/document.xml`, headers, footers, footnotes, endnotes, comments).
    Docx,
    /// DrawingML / PresentationML parts (`ppt/slides/slide*.xml`, `ppt/notesSlides/*.xml`, `ppt/comments/*.xml`).
    Pptx,
    /// SpreadsheetML shared strings (`xl/sharedStrings.xml`), skipping phonetic `<rPh>` runs.
    XlsxSharedStrings,
}

impl OoxmlRunKind {
    /// Return the run-merging profile for a zip entry path, or `None` if it
    /// should use the fallback XML handler or be skipped.
    pub(crate) fn for_part(name: &str) -> Option<Self> {
        let n = name.replace('\\', "/").to_ascii_lowercase();
        if !n.ends_with(".xml") || n.contains("_rels/") {
            return None;
        }
        if n == "word/document.xml"
            || (n.starts_with("word/header") && n.ends_with(".xml"))
            || (n.starts_with("word/footer") && n.ends_with(".xml"))
            || n == "word/footnotes.xml"
            || n == "word/endnotes.xml"
            || n == "word/comments.xml"
        {
            return Some(Self::Docx);
        }
        if (n.starts_with("ppt/slides/slide") && n.ends_with(".xml"))
            || n.starts_with("ppt/notesslides/")
            || n.starts_with("ppt/comments/")
        {
            return Some(Self::Pptx);
        }
        if n == "xl/sharedstrings.xml" {
            return Some(Self::XlsxSharedStrings);
        }
        None
    }

    fn is_paragraph(self, name: &str) -> bool {
        match self {
            Self::Docx => name == "w:p",
            Self::Pptx => name == "a:p",
            Self::XlsxSharedStrings => name == "si" || name == "x:si",
        }
    }

    fn is_text_container(self, name: &str) -> bool {
        match self {
            Self::Docx => matches!(name, "w:t" | "w:delText" | "w:instrText"),
            Self::Pptx => name == "a:t",
            Self::XlsxSharedStrings => name == "t" || name == "x:t",
        }
    }

    fn is_skip_subtree(self, name: &str) -> bool {
        match self {
            Self::XlsxSharedStrings => name == "rPh" || name == "x:rPh",
            _ => false,
        }
    }

    fn separator_for(self, name: &str) -> Option<&'static str> {
        match self {
            Self::Docx => match name {
                "w:tab" => Some("\t"),
                "w:br" | "w:cr" => Some("\n"),
                "w:noBreakHyphen" => Some("-"),
                _ => None,
            },
            Self::Pptx => match name {
                "a:br" => Some("\n"),
                "a:tab" => Some("\t"),
                _ => None,
            },
            Self::XlsxSharedStrings => None,
        }
    }

    fn is_fld_simple(self, name: &str) -> bool {
        matches!(self, Self::Docx) && name == "w:fldSimple"
    }

    fn needs_xml_space_preserve(self, name: &str) -> bool {
        match self {
            Self::Docx => matches!(name, "w:t" | "w:delText" | "w:instrText"),
            Self::Pptx => name == "a:t",
            Self::XlsxSharedStrings => name == "t" || name == "x:t",
        }
    }
}

struct RunPiece {
    event_idx: usize,
    open_idx: Option<usize>,
    open_needs_space: bool,
    logical_start: usize,
    logical_end: usize,
    decoded: String,
    is_cdata: bool,
}

struct ParagraphFrame {
    events: Vec<Event<'static>>,
    pieces: Vec<RunPiece>,
    logical: String,
    /// Stack of active text containers: `(event_idx_of_start_tag, needs_xml_space)`.
    text_stack: Vec<(usize, bool)>,
    /// Depth inside `<w:fldSimple>` when directly inside a paragraph.
    fld_simple_depth: usize,
    /// Depth inside skipped subtrees (e.g. XLSX phonetic `<rPh>`).
    skip_depth: usize,
}

impl ParagraphFrame {
    fn new(open: Event<'static>) -> Self {
        Self {
            events: vec![open],
            pieces: Vec::new(),
            logical: String::new(),
            text_stack: Vec::new(),
            fld_simple_depth: 0,
            skip_depth: 0,
        }
    }

    fn push_separator(&mut self, sep: &str) {
        if self.skip_depth == 0 {
            self.logical.push_str(sep);
        }
    }

    fn push_text_piece(&mut self, event: Event<'static>, decoded: String, is_cdata: bool) {
        let event_idx = self.events.len();
        self.events.push(event);
        if self.skip_depth > 0 {
            return;
        }
        let active_text = self.text_stack.last().copied();
        let active_direct_fld = active_text.is_none() && self.fld_simple_depth > 0;
        if active_text.is_none() && !active_direct_fld {
            return;
        }
        if decoded.is_empty() {
            return;
        }
        let start = self.logical.len();
        self.logical.push_str(&decoded);
        let end = self.logical.len();
        let (open_idx, open_needs_space) = match active_text {
            Some((idx, needs)) => (Some(idx), needs),
            None => (None, false),
        };
        self.pieces.push(RunPiece {
            event_idx,
            open_idx,
            open_needs_space,
            logical_start: start,
            logical_end: end,
            decoded,
            is_cdata,
        });
    }

    fn finalize_and_redact(
        mut self,
        ps: &PatternSet,
        mode: RedactMode,
        mask_char: char,
        include_keywords: bool,
    ) -> (Vec<Event<'static>>, usize, Vec<String>) {
        let spans = collect_spans(&self.logical, ps, include_keywords);
        if spans.is_empty() || self.pieces.is_empty() {
            return (self.events, 0, Vec::new());
        }

        // Greedy non-overlapping selection (matches sanitize_text_with_detectors).
        let mut selected = Vec::new();
        let mut cursor = 0usize;
        let mut detectors = Vec::new();
        for sp in spans {
            if sp.start < cursor {
                continue;
            }
            if !detectors.contains(&sp.detector) {
                detectors.push(sp.detector.clone());
            }
            cursor = sp.end;
            selected.push(sp);
        }

        // Prepare per-piece replacement slices: (local_start, local_end, replacement).
        let mut piece_edits: Vec<Vec<(usize, usize, String)>> = vec![Vec::new(); self.pieces.len()];
        let mut count = 0usize;

        for sp in &selected {
            let matched = &self.logical[sp.start..sp.end];
            let full_repl = redact_value(matched, &sp.label, mode, mask_char);
            let mut emitted_non_mask = false;
            let mut touched_any = false;

            for (p_idx, piece) in self.pieces.iter().enumerate() {
                if piece.logical_end <= sp.start {
                    continue;
                }
                if piece.logical_start >= sp.end {
                    break;
                }
                let ov_start = sp.start.max(piece.logical_start) - piece.logical_start;
                let ov_end = sp.end.min(piece.logical_end) - piece.logical_start;
                if ov_start >= ov_end {
                    continue;
                }
                touched_any = true;
                let slice_repl = match mode {
                    RedactMode::Mask => {
                        let slice = &piece.decoded[ov_start..ov_end];
                        slice
                            .chars()
                            .map(|c| if c.is_whitespace() { c } else { mask_char })
                            .collect()
                    }
                    RedactMode::Label | RedactMode::Hash | RedactMode::Remove => {
                        if !emitted_non_mask {
                            emitted_non_mask = true;
                            full_repl.clone()
                        } else {
                            String::new()
                        }
                    }
                };
                piece_edits[p_idx].push((ov_start, ov_end, slice_repl));
            }
            if touched_any {
                count += 1;
            }
        }

        if count == 0 {
            return (self.events, 0, Vec::new());
        }

        // Apply edits to each touched piece and mark enclosing text elements
        // for `xml:space="preserve"` when boundary whitespace is present.
        let mut preserve_indices = Vec::new();
        for (p_idx, edits) in piece_edits.into_iter().enumerate() {
            if edits.is_empty() {
                continue;
            }
            let piece = &self.pieces[p_idx];
            let mut rebuilt = String::with_capacity(piece.decoded.len());
            let mut pos = 0usize;
            for (s, e, repl) in edits {
                rebuilt.push_str(&piece.decoded[pos..s]);
                rebuilt.push_str(&repl);
                pos = e;
            }
            rebuilt.push_str(&piece.decoded[pos..]);

            if piece.open_needs_space
                && (rebuilt.starts_with(char::is_whitespace)
                    || rebuilt.ends_with(char::is_whitespace))
            {
                if let Some(open_idx) = piece.open_idx {
                    if !preserve_indices.contains(&open_idx) {
                        preserve_indices.push(open_idx);
                    }
                }
            }

            self.events[piece.event_idx] = if piece.is_cdata {
                Event::CData(BytesCData::new(&rebuilt).into_owned())
            } else {
                Event::Text(BytesText::new(&rebuilt).into_owned())
            };
        }

        for idx in preserve_indices {
            if let Event::Start(ref mut tag) = self.events[idx] {
                let has_xml_space = tag
                    .attributes()
                    .flatten()
                    .any(|a| a.key.as_ref() == "xml:space");
                if !has_xml_space {
                    tag.push_attribute(("xml:space", "preserve"));
                }
            }
        }

        (self.events, count, detectors)
    }
}

fn decode_general_ref(r: &BytesRef<'_>) -> Result<String> {
    if let Some(ch) = r.resolve_char_ref().context("invalid numeric XML character reference")? {
        return Ok(ch.to_string());
    }
    let name = r.as_ref();
    let decoded = match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        other => return Ok(format!("&{};", other)),
    };
    Ok(decoded.to_string())
}

fn redact_fld_simple_instr(
    start: &BytesStart<'_>,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (BytesStart<'static>, usize, Vec<String>) {
    let mut changed = false;
    let mut count = 0usize;
    let mut detectors = Vec::new();
    let mut rebuilt = start.to_owned();
    rebuilt.clear_attributes();

    for attr in start.attributes() {
        match attr {
            Ok(a) if a.key.as_ref() == "w:instr" => {
                let raw = quick_xml::escape::unescape(a.value.as_ref())
                    .unwrap_or_else(|_| std::borrow::Cow::Owned(a.value.as_ref().to_string()));
                let (clean, n, dets) =
                    sanitize_text_with_detectors(&raw, ps, mode, mask_char, include_keywords);
                if n > 0 {
                    changed = true;
                    count += n;
                    push_unique_detectors(&mut detectors, &dets);
                    rebuilt.push_attribute(("w:instr", clean.as_str()));
                } else {
                    rebuilt.push_attribute(a);
                }
            }
            Ok(a) => rebuilt.push_attribute(a),
            Err(_) => return (start.to_owned(), 0, Vec::new()),
        }
    }

    if changed {
        (rebuilt, count, detectors)
    } else {
        (start.to_owned(), 0, Vec::new())
    }
}

/// Redact an OOXML XML document with paragraph/shared-string run merging.
///
/// Fails closed (`Err`) on malformed XML so corrupted partial output is never
/// written back into an Office archive.
pub(crate) fn redact_ooxml_runs_with_detectors(
    xml: &str,
    kind: OoxmlRunKind,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> Result<(String, usize, Vec<String>)> {
    let mut reader = Reader::from_str(xml);
    // Preserve all whitespace inside text runs — trimming corrupts words and
    // breaks exact spacing in Office documents.
    reader.config_mut().trim_text(false);

    let mut writer = Writer::new(Cursor::new(Vec::with_capacity(xml.len())));
    let mut stack: Vec<ParagraphFrame> = Vec::new();
    let mut total = 0usize;
    let mut matched_detectors: Vec<String> = Vec::new();

    loop {
        let event = reader.read_event().context("malformed OOXML XML")?;
        match event {
            Event::Eof => {
                if !stack.is_empty() {
                    anyhow::bail!("malformed OOXML XML: unclosed paragraph element");
                }
                break;
            }
            Event::Start(e) => {
                let name = e.name().as_ref().to_string();
                if kind.is_paragraph(&name) {
                    stack.push(ParagraphFrame::new(Event::Start(e.into_owned())));
                    continue;
                }
                if let Some(frame) = stack.last_mut() {
                    if kind.is_skip_subtree(&name) {
                        frame.skip_depth += 1;
                        frame.events.push(Event::Start(e.into_owned()));
                        continue;
                    }
                    let start_event = if kind.is_fld_simple(&name) && frame.skip_depth == 0 {
                        let (updated, n, dets) =
                            redact_fld_simple_instr(&e, ps, mode, mask_char, include_keywords);
                        total += n;
                        push_unique_detectors(&mut matched_detectors, &dets);
                        frame.fld_simple_depth += 1;
                        Event::Start(updated)
                    } else {
                        Event::Start(e.into_owned())
                    };
                    let idx = frame.events.len();
                    frame.events.push(start_event);
                    if frame.skip_depth == 0 && kind.is_text_container(&name) {
                        frame
                            .text_stack
                            .push((idx, kind.needs_xml_space_preserve(&name)));
                    } else if let Some(sep) = kind.separator_for(&name) {
                        frame.push_separator(sep);
                    }
                } else {
                    writer
                        .write_event(Event::Start(e))
                        .context("write OOXML start tag")?;
                }
            }
            Event::Empty(e) => {
                let name = e.name().as_ref().to_string();
                if let Some(frame) = stack.last_mut() {
                    if kind.is_fld_simple(&name) && frame.skip_depth == 0 {
                        let (updated, n, dets) =
                            redact_fld_simple_instr(&e, ps, mode, mask_char, include_keywords);
                        total += n;
                        push_unique_detectors(&mut matched_detectors, &dets);
                        frame.events.push(Event::Empty(updated));
                    } else {
                        if let Some(sep) = kind.separator_for(&name) {
                            frame.push_separator(sep);
                        }
                        frame.events.push(Event::Empty(e.into_owned()));
                    }
                } else {
                    writer
                        .write_event(Event::Empty(e))
                        .context("write OOXML empty tag")?;
                }
            }
            Event::End(e) => {
                let name = e.name().as_ref().to_string();
                if kind.is_paragraph(&name) {
                    if let Some(mut frame) = stack.pop() {
                        frame.events.push(Event::End(e.into_owned()));
                        let (events, n, dets) =
                            frame.finalize_and_redact(ps, mode, mask_char, include_keywords);
                        total += n;
                        push_unique_detectors(&mut matched_detectors, &dets);
                        if let Some(parent) = stack.last_mut() {
                            // Nested paragraph (e.g. inside a textbox): append
                            // finalized events verbatim to parent without
                            // merging them into the outer paragraph's text.
                            parent.events.extend(events);
                        } else {
                            for ev in events {
                                writer.write_event(ev).context("write OOXML event")?;
                            }
                        }
                    } else {
                        writer
                            .write_event(Event::End(e))
                            .context("write OOXML end tag")?;
                    }
                    continue;
                }
                if let Some(frame) = stack.last_mut() {
                    if kind.is_skip_subtree(&name) && frame.skip_depth > 0 {
                        frame.skip_depth -= 1;
                    } else if frame.skip_depth == 0 {
                        if kind.is_text_container(&name) {
                            frame.text_stack.pop();
                        } else if kind.is_fld_simple(&name) && frame.fld_simple_depth > 0 {
                            frame.fld_simple_depth -= 1;
                        }
                    }
                    frame.events.push(Event::End(e.into_owned()));
                } else {
                    writer
                        .write_event(Event::End(e))
                        .context("write OOXML end tag")?;
                }
            }
            Event::Text(e) => {
                if let Some(frame) = stack.last_mut() {
                    let decoded = e.as_ref().to_string();
                    frame.push_text_piece(Event::Text(e.into_owned()), decoded, false);
                } else {
                    writer
                        .write_event(Event::Text(e))
                        .context("write OOXML text")?;
                }
            }
            Event::GeneralRef(e) => {
                if let Some(frame) = stack.last_mut() {
                    let decoded = decode_general_ref(&e)?;
                    frame.push_text_piece(Event::GeneralRef(e.into_owned()), decoded, false);
                } else {
                    writer
                        .write_event(Event::GeneralRef(e))
                        .context("write OOXML entity ref")?;
                }
            }
            Event::CData(e) => {
                if let Some(frame) = stack.last_mut() {
                    let decoded = e.as_ref().to_string();
                    frame.push_text_piece(Event::CData(e.into_owned()), decoded, true);
                } else {
                    writer
                        .write_event(Event::CData(e))
                        .context("write OOXML CDATA")?;
                }
            }
            other => {
                if let Some(frame) = stack.last_mut() {
                    frame.events.push(other.into_owned());
                } else {
                    writer
                        .write_event(other)
                        .context("write OOXML passthrough event")?;
                }
            }
        }
    }

    let bytes = writer.into_inner().into_inner();
    let out = String::from_utf8(bytes).context("OOXML output is not valid UTF-8")?;
    Ok((out, total, matched_detectors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RegexPattern;
    use regex::{Regex, RegexSet};

    fn test_patterns() -> PatternSet {
        let raw = [
            ("PAN", "PAN", r"\b([A-Z]{5}\d{4}[A-Z])\b"),
            ("AADHAAR", "Aadhaar", r"\b(\d{4}\s?\d{4}\s?\d{4})\b"),
            (
                "EMAIL",
                "EMAIL",
                r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
            ),
        ];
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

    /// Parse XML strictly with quick-xml and collect concatenated visible text.
    fn assert_valid_xml_and_extract(xml: &str, kind: OoxmlRunKind) -> String {
        let mut r = Reader::from_str(xml);
        r.config_mut().trim_text(false);
        let mut out = String::new();
        let mut in_text = false;
        let mut skip = 0usize;
        loop {
            match r.read_event().unwrap_or_else(|e| panic!("invalid XML ({e}): {xml}")) {
                Event::Eof => break,
                Event::Start(e) => {
                    let n = e.name().as_ref().to_string();
                    if kind.is_skip_subtree(&n) {
                        skip += 1;
                    } else if skip == 0 && kind.is_text_container(&n) {
                        in_text = true;
                    }
                }
                Event::End(e) => {
                    let n = e.name().as_ref().to_string();
                    if kind.is_skip_subtree(&n) && skip > 0 {
                        skip -= 1;
                    } else if kind.is_text_container(&n) {
                        in_text = false;
                    }
                }
                Event::Text(e) if in_text && skip == 0 => out.push_str(e.as_ref()),
                Event::GeneralRef(e) if in_text && skip == 0 => {
                    out.push_str(&decode_general_ref(&e).unwrap());
                }
                Event::CData(e) if in_text && skip == 0 => out.push_str(e.as_ref()),
                _ => {}
            }
        }
        out
    }

    #[test]
    fn part_role_mapping_covers_docx_pptx_and_xlsx() {
        for p in [
            "word/document.xml",
            "word/header1.xml",
            "word/footer2.xml",
            "word/footnotes.xml",
            "word/endnotes.xml",
            "word/comments.xml",
        ] {
            assert_eq!(OoxmlRunKind::for_part(p), Some(OoxmlRunKind::Docx), "{p}");
        }
        for p in [
            "ppt/slides/slide1.xml",
            "ppt/notesSlides/notesSlide1.xml",
            "ppt/comments/comment1.xml",
        ] {
            assert_eq!(OoxmlRunKind::for_part(p), Some(OoxmlRunKind::Pptx), "{p}");
        }
        assert_eq!(
            OoxmlRunKind::for_part("xl/sharedStrings.xml"),
            Some(OoxmlRunKind::XlsxSharedStrings)
        );
        assert_eq!(OoxmlRunKind::for_part("xl/worksheets/sheet1.xml"), None);
        assert_eq!(OoxmlRunKind::for_part("word/_rels/document.xml.rels"), None);
        assert_eq!(OoxmlRunKind::for_part("docProps/core.xml"), None);
    }

    #[test]
    fn docx_split_pan_across_runs_masks_and_preserves_formatting_and_declaration() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:rPr><w:b/></w:rPr><w:t>ID: </w:t></w:r><w:r><w:rPr><w:i/></w:rPr><w:t>ABC</w:t></w:r><w:r><w:t>DE12</w:t></w:r><w:r><w:t>34F</w:t></w:r></w:p></w:body></w:document>"#;
        let (out, n, dets) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(dets, vec!["PAN"]);
        assert!(out.starts_with(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#));
        assert!(out.contains(r#"xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main""#));
        assert!(out.contains("<w:b/>") && out.contains("<w:i/>"));
        let extracted = assert_valid_xml_and_extract(&out, OoxmlRunKind::Docx);
        assert_eq!(extracted, "ID: **********");
        assert!(!out.contains("ABC"));
        assert!(!out.contains("DE12"));
        assert!(!out.contains("34F"));
    }

    #[test]
    fn docx_label_mode_emits_single_placeholder_across_split_runs() {
        let xml = r#"<w:p><w:r><w:t>ABCDE</w:t></w:r><w:r><w:t>1234F</w:t></w:r></w:p>"#;
        let (out, n, _) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Label,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 1);
        let extracted = assert_valid_xml_and_extract(&out, OoxmlRunKind::Docx);
        assert_eq!(extracted, "[PAN]");
        assert_eq!(out.matches("[PAN]").count(), 1);
    }

    #[test]
    fn docx_numeric_entity_split_cannot_bypass_detection() {
        // &#x41; = 'A', &#x46; = 'F' -> ABCDE1234F
        let xml = r#"<w:p><w:r><w:t>&#x41;BC</w:t></w:r><w:r><w:t>DE1234&#x46;</w:t></w:r></w:p>"#;
        let (out, n, dets) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(dets, vec!["PAN"]);
        let extracted = assert_valid_xml_and_extract(&out, OoxmlRunKind::Docx);
        assert_eq!(extracted, "**********");
        assert!(!out.contains("&#x41;"));
        assert!(!out.contains("&#x46;"));
    }

    #[test]
    fn docx_del_text_instr_text_and_fld_simple_are_redacted() {
        let xml = r#"<w:body>
<w:p><w:del><w:r><w:delText>2345 </w:delText></w:r><w:r><w:delText>6789 0124</w:delText></w:r></w:del></w:p>
<w:p><w:r><w:instrText>HYPERLINK mailto:alice</w:instrText></w:r><w:r><w:instrText>@example.com</w:instrText></w:r></w:p>
<w:p><w:fldSimple w:instr="HYPERLINK mailto:bob@example.com"><w:r><w:t>AB</w:t></w:r><w:r><w:t>CDE1234F</w:t></w:r></w:fldSimple></w:p>
</w:body>"#;
        let (out, n, dets) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 4, "expected Aadhaar, instrText email, fldSimple instr email, fldSimple PAN: {out}");
        assert!(dets.contains(&"Aadhaar".to_string()));
        assert!(dets.contains(&"EMAIL".to_string()));
        assert!(dets.contains(&"PAN".to_string()));
        assert!(!out.contains("2345"));
        assert!(!out.contains("6789"));
        assert!(!out.contains("alice"));
        assert!(!out.contains("bob@example.com"));
        assert!(!out.contains("CDE1234F"));
        let _ = assert_valid_xml_and_extract(&out, OoxmlRunKind::Docx);
    }

    #[test]
    fn docx_whitespace_boundary_gets_xml_space_preserve_and_breaks_separate_tokens() {
        // Separated by <w:br/> — must NOT merge "ABCDE" and "1234F" into a fake PAN.
        let xml_br = r#"<w:p><w:r><w:t>ABCDE</w:t></w:r><w:r><w:br/></w:r><w:r><w:t>1234F</w:t></w:r></w:p>"#;
        let (out_br, n_br, _) = redact_ooxml_runs_with_detectors(
            xml_br,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n_br, 0);
        assert_eq!(out_br, xml_br);

        // Split Aadhaar preserves trailing whitespace and adds xml:space="preserve" when missing.
        let xml_sp = r#"<w:p><w:r><w:t>2345 </w:t></w:r><w:r><w:t>6789 0124</w:t></w:r></w:p>"#;
        let (out_sp, n_sp, _) = redact_ooxml_runs_with_detectors(
            xml_sp,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n_sp, 1);
        assert!(out_sp.contains(r#"xml:space="preserve""#), "{out_sp}");
        let extracted = assert_valid_xml_and_extract(&out_sp, OoxmlRunKind::Docx);
        assert_eq!(extracted, "**** **** ****");
    }

    #[test]
    fn docx_entity_ampersand_and_multibyte_unicode_adjacent_to_secret() {
        let xml = r#"<w:p><w:r><w:t>नाम &amp; पैन </w:t></w:r><w:r><w:t>₹ABCDE</w:t></w:r><w:r><w:t>1234F</w:t></w:r></w:p>"#;
        let (out, n, _) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 1);
        let extracted = assert_valid_xml_and_extract(&out, OoxmlRunKind::Docx);
        assert_eq!(extracted, "नाम & पैन ₹**********");
        assert!(out.contains("&amp;"), "untouched &amp; should remain escaped: {out}");
    }

    #[test]
    fn pptx_merges_at_and_afld_and_respects_abr_line_breaks() {
        let xml = r#"<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
<a:p><a:r><a:t>user.</a:t></a:r><a:fld id="{1}"><a:t>name@</a:t></a:fld><a:r><a:t>corp.example</a:t></a:r><a:br/><a:r><a:t>ABCDE</a:t></a:r><a:br/><a:r><a:t>1234F</a:t></a:r></a:p>
</p:sld>"#;
        let (out, n, dets) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::Pptx,
            &test_patterns(),
            RedactMode::Label,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(dets, vec!["EMAIL"]);
        let extracted = assert_valid_xml_and_extract(&out, OoxmlRunKind::Pptx);
        assert_eq!(extracted, "[EMAIL]ABCDE1234F");
        assert!(!out.contains("corp.example"));
    }

    #[test]
    fn xlsx_shared_strings_merges_runs_and_skips_phonetic_rph() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><r><t>ABCDE</t></r><rPh sb="0" eb="5"><t>1234F</t></rPh><r><t>1234F</t></r></si>
  <si><t>Safe</t><rPh sb="0" eb="4"><t>ABCDE1234F</t></rPh></si>
</sst>"#;
        let (out, n, dets) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::XlsxSharedStrings,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 1, "only visible merged text should be redacted: {out}");
        assert_eq!(dets, vec!["PAN"]);
        let extracted = assert_valid_xml_and_extract(&out, OoxmlRunKind::XlsxSharedStrings);
        assert_eq!(extracted, "**********Safe");
        // Phonetic <rPh> content must be completely untouched.
        assert!(out.contains(r#"<rPh sb="0" eb="5"><t>1234F</t></rPh>"#), "{out}");
        assert!(out.contains(r#"<rPh sb="0" eb="4"><t>ABCDE1234F</t></rPh>"#), "{out}");
    }

    #[test]
    fn nested_paragraph_inside_textbox_is_redacted_independently() {
        let xml = r#"<w:p><w:r><w:t>ABCDE</w:t></w:r><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>PQRST</w:t></w:r><w:r><w:t>6789K</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>1234F</w:t></w:r></w:p>"#;
        let (out, n, _) = redact_ooxml_runs_with_detectors(
            xml,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Label,
            '*',
            false,
        )
        .unwrap();
        assert_eq!(n, 2, "{out}");
        assert_eq!(out.matches("[PAN]").count(), 2, "{out}");
        assert!(!out.contains("PQRST"));
        assert!(!out.contains("ABCDE"));
        let _ = assert_valid_xml_and_extract(&out, OoxmlRunKind::Docx);
    }

    #[test]
    fn malformed_xml_fails_closed() {
        let bad = r#"<w:p><w:r><w:t>ABCDE1234F</w:t></w:p>"#;
        let err = redact_ooxml_runs_with_detectors(
            bad,
            OoxmlRunKind::Docx,
            &test_patterns(),
            RedactMode::Mask,
            '*',
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("OOXML"), "{err:#}");
    }
}
