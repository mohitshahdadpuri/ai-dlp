# File Exchange Sample — extension ↔ Rust host

A minimal, self-contained demo: a Chrome/Edge MV3 extension and a small Rust
executable that exchange files over local HTTP. The maximum file size is
**configurable and defaults to 500 MB**. Both sides stream, so a half-gigabyte
transfer never has to sit fully in memory.

```
┌──────────────┐   POST /upload?name=…   ┌───────────────────┐
│  Extension   │ ──────────────────────► │  file-exchange-   │
│  (popup UI)  │ ◄────────────────────── │  host (Rust exe)  │──► ./exchange/*
└──────────────┘   GET  /download?name=… └───────────────────┘
        └───────── GET /config, GET /files ─────────┘
```

The extension reads the cap from the host's `/config` at connect time and
refuses oversize files instantly; the host **also** enforces the cap while it
writes, so it stays authoritative even if the client is bypassed.

## Layout

```
file-exchange-sample/
├── host/                 Rust executable (the file server)
│   ├── Cargo.toml
│   └── src/main.rs
└── extension/            MV3 browser extension
    ├── manifest.json
    ├── popup.html
    ├── popup.css
    └── popup.js
```

## 1. Build and run the host

Needs a Rust toolchain (`rustup` / `cargo`). One dependency, `tiny_http` — pure
Rust, no C compiler or OpenSSL required.

```bash
cd host
cargo run --release            # listens on 127.0.0.1:8765, cap 500 MB
```

Configure it (flags override env vars override defaults):

```bash
cargo run --release -- --max-size-mb 250
cargo run --release -- --max-size-mb 1024 --port 9000 --dir /srv/exchange

# or via environment
FX_MAX_SIZE_MB=200 FX_PORT=9000 cargo run --release
```

| Setting        | Flag             | Env              | Default     |
| -------------- | ---------------- | ---------------- | ----------- |
| Max size (MB)  | `--max-size-mb`  | `FX_MAX_SIZE_MB` | `500`       |
| Port           | `--port`         | `FX_PORT`        | `8765`      |
| Bind address   | `--host`         | `FX_HOST`        | `127.0.0.1` |
| Exchange dir   | `--dir`          | `FX_DIR`         | `./exchange`|

The built binary lands in `host/target/release/file-exchange-host` (`.exe` on
Windows) and can be run on its own.

## 2. Load the extension

1. Open `chrome://extensions` (or `edge://extensions`).
2. Turn on **Developer mode**.
3. **Load unpacked** → pick the `extension/` folder.
4. Click the toolbar icon. It connects to `127.0.0.1:8765`, shows the host's
   max size, and lists whatever is in the exchange dir.

Host and port are editable in the popup and remembered. `host_permissions`
covers any `localhost` / `127.0.0.1` port, and the host sends permissive CORS
headers, so changing the port needs no manifest edit.

## HTTP protocol

| Method | Path                      | Purpose                                             |
| ------ | ------------------------- | --------------------------------------------------- |
| GET    | `/config`                 | `{ maxSizeBytes, maxSizeMb, dir }`                  |
| GET    | `/files`                  | `{ files: [ { name, size } ] }`                     |
| POST   | `/upload?name=<file>`     | Raw body streamed to `<dir>/<file>`; `413` if over cap |
| GET    | `/download?name=<file>`   | Streams the file back as an attachment              |
| OPTIONS| any                       | CORS preflight → `204`                              |

Upload sends the file as the raw request body (no base64), so bytes go straight
from disk to the wire. Download relies on `Content-Disposition: attachment`, so
the browser streams it to disk instead of buffering it in the extension.

## Notes / limits

- **Localhost dev tool.** CORS is wide open (`*`) and there is no auth or TLS.
  For anything beyond a local machine: bind carefully, add a token, move to
  HTTPS, and scope the CORS origin.
- Filenames are reduced to a bare name and `.`/`..`/separators are rejected, so
  uploads cannot escape the exchange directory.
- The extension talks to the host directly from the popup rather than proxying
  through the background worker — streaming a 500 MB `File` through the runtime
  message channel would force a base64 copy, which defeats the point.
