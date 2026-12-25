# Third-Party Notices — PDF Rasterization & OOXML Run-Merging

This file documents the third-party crates and embedded assets introduced for
pure-Rust scanned-PDF rasterization (`hayro`) and OOXML run-merging
(`quick-xml`) in `aidlp-sanitizer`. (Root `THIRD_PARTY_NOTICES.md` is managed
separately.)

Enabled `hayro` features in `aidlp-sanitizer/Cargo.toml`:
default features (`embed-fonts`, `embed-cmaps`). No `pdfium`, `mupdf`, or
`poppler`/`pdftoppm` runtime binaries or DLLs are bundled.

---

## `quick-xml` 0.42.0

- **License:** MIT
- **Repository:** <https://github.com/tafia/quick-xml>
- **Usage:** Streaming OOXML paragraph/shared-string run-merging redaction
  (shared with `calamine` 0.41.0).

---

## `hayro` 0.10.0 (`hayro-interpret` 0.10.0, `hayro-syntax` 0.10.0, `hayro-font` 0.6.0, `hayro-cmap` 0.1.2)

- **License:** Apache-2.0 OR MIT (at your option)
- **Repository:** <https://github.com/LaurenzV/hayro>
- **Usage:** Pure-Rust CPU PDF page rasterization into RGB bitmaps for
  scanned-PDF OCR redaction.

---

## Embedded Assets via `hayro` Default Features

### 1. Foxit Base-14 Fonts (`hayro-font` 0.6.0 — `embed-fonts` feature)

Extracted from PDFium (`Foxit*.pfb`). Licensed under the BSD-3-Clause license:

```text
Copyright 2014 PDFium Authors. All rights reserved.
Original code copyright 2014 Foxit Software Inc. http://www.foxitsoftware.com

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 2. Predefined Adobe CMaps (`hayro-cmap` 0.1.2 — `embed-cmaps` feature)

Source: <https://github.com/LaurenzV/cmap-resources/tree/hayro> (`cmaps.brotli`).
Licensed under the BSD-3-Clause license:

```text
Copyright 1990-2023 Adobe. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

Redistributions of source code must retain the above copyright notice,
this list of conditions and the following disclaimer.

Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

Neither the name of Adobe nor the names of its contributors may be
used to endorse or promote products derived from this software without
specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 3. Color Profiles (`hayro-interpret` 0.10.0)

- `CGATS001Compat-v2-micro.icc` — CMYK profile from
  <https://github.com/saucecontrol/Compact-ICC-Profiles>, available under
  **CC0-1.0 Universal**.
- `LAB.icc` — generated with LCMS2, available under **CC0-1.0 Universal**.
