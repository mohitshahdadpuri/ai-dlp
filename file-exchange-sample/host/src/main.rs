//! file-exchange-host
//! ------------------
//! A small local HTTP server that a browser extension talks to in order to
//! push files up and pull them back down. It is deliberately dependency-light
//! (only `tiny_http`) and streams both directions, so the configurable size cap
//! — 500 MB by default — never forces a whole file into memory.
//!
//! Endpoints (all send permissive CORS headers so a `chrome-extension://` origin
//! can reach them; fine for a localhost dev tool, tighten before shipping):
//!
//!   GET  /config              -> { "maxSizeBytes": N, "maxSizeMb": M, "dir": "..." }
//!   GET  /files               -> { "files": [ { "name": "...", "size": N } ] }
//!   POST /upload?name=foo.bin -> streams the body to <dir>/foo.bin, enforcing the
//!                                cap as it writes; 413 if the file is over the cap
//!   GET  /download?name=foo   -> streams <dir>/foo back with an attachment header
//!   OPTIONS *                 -> 204 (CORS preflight)
//!
//! Configuration (CLI flags win over env vars win over defaults):
//!   --max-size-mb N   or  FX_MAX_SIZE_MB   (default 500)
//!   --port N          or  FX_PORT          (default 8765)
//!   --host ADDR       or  FX_HOST          (default 127.0.0.1)
//!   --dir PATH        or  FX_DIR           (default ./exchange)

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const CHUNK: usize = 64 * 1024;

struct Config {
    max_bytes: u64,
    host: String,
    port: u16,
    dir: PathBuf,
}

fn main() {
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("config error: {msg}");
            eprintln!();
            print_usage();
            std::process::exit(2);
        }
    };

    if let Err(e) = fs::create_dir_all(&cfg.dir) {
        eprintln!("could not create exchange dir {:?}: {e}", cfg.dir);
        std::process::exit(1);
    }

    let addr = format!("{}:{}", cfg.host, cfg.port);
    let server = match Server::http(&addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("could not bind {addr}: {e}");
            std::process::exit(1);
        }
    };

    let mb = cfg.max_bytes as f64 / (1024.0 * 1024.0);
    println!("file-exchange-host listening on http://{addr}");
    println!("  exchange dir : {}", cfg.dir.display());
    println!("  max file size: {mb:.0} MB ({} bytes)", cfg.max_bytes);
    println!("  endpoints    : GET /config  GET /files  POST /upload  GET /download");

    for request in server.incoming_requests() {
        if let Err(e) = route(request, &cfg) {
            eprintln!("request error: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

fn route(request: Request, cfg: &Config) -> io::Result<()> {
    let method = request.method().clone();
    let url = request.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();

    // CORS preflight — the browser sends this before the real POST/GET.
    if method == Method::Options {
        return respond_empty(request, 204);
    }

    match (&method, path.as_str()) {
        (Method::Get, "/") | (Method::Get, "/health") => {
            respond_text(request, 200, "file-exchange-host ok")
        }
        (Method::Get, "/config") => handle_config(request, cfg),
        (Method::Get, "/files") => handle_list(request, cfg),
        (Method::Post, "/upload") => handle_upload(request, cfg, &url),
        (Method::Get, "/download") => handle_download(request, cfg, &url),
        _ => respond_json(request, 404, r#"{"ok":false,"error":"not found"}"#),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

fn handle_config(request: Request, cfg: &Config) -> io::Result<()> {
    let mb = cfg.max_bytes / (1024 * 1024);
    let body = format!(
        r#"{{"maxSizeBytes":{},"maxSizeMb":{},"dir":{}}}"#,
        cfg.max_bytes,
        mb,
        json_string(&cfg.dir.display().to_string())
    );
    respond_json(request, 200, &body)
}

fn handle_list(request: Request, cfg: &Config) -> io::Result<()> {
    let mut items: Vec<(String, u64)> = Vec::new();
    if let Ok(entries) = fs::read_dir(&cfg.dir) {
        for entry in entries.flatten() {
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                items.push((name, meta.len()));
            }
        }
    }
    items.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));

    let mut body = String::from(r#"{"files":["#);
    for (i, (name, size)) in items.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&format!(
            r#"{{"name":{},"size":{}}}"#,
            json_string(name),
            size
        ));
    }
    body.push_str("]}");
    respond_json(request, 200, &body)
}

fn handle_upload(mut request: Request, cfg: &Config, url: &str) -> io::Result<()> {
    let name = match query_param(url, "name").and_then(|n| safe_filename(&n)) {
        Some(n) => n,
        None => {
            return respond_json(
                request,
                400,
                r#"{"ok":false,"error":"missing or invalid ?name="}"#,
            )
        }
    };

    // Fast reject: if the client announced a Content-Length over the cap, say so
    // before reading a single byte of the body.
    if let Some(len) = content_length(&request) {
        if len > cfg.max_bytes {
            return respond_json(
                request,
                413,
                &format!(
                    r#"{{"ok":false,"error":"file exceeds cap","maxSizeBytes":{}}}"#,
                    cfg.max_bytes
                ),
            );
        }
    }

    let dest = cfg.dir.join(&name);

    // Stream body -> file, counting bytes, aborting if it crosses the cap.
    // The cap check here is authoritative: it also catches chunked uploads that
    // never sent a Content-Length.
    let outcome = {
        let reader = request.as_reader();
        stream_to_file(reader, &dest, cfg.max_bytes)
    };

    match outcome {
        Ok(written) => respond_json(
            request,
            200,
            &format!(r#"{{"ok":true,"name":{},"size":{}}}"#, json_string(&name), written),
        ),
        Err(UploadError::TooLarge) => {
            let _ = fs::remove_file(&dest);
            respond_json(
                request,
                413,
                &format!(
                    r#"{{"ok":false,"error":"file exceeds cap","maxSizeBytes":{}}}"#,
                    cfg.max_bytes
                ),
            )
        }
        Err(UploadError::Io(e)) => {
            let _ = fs::remove_file(&dest);
            respond_json(
                request,
                500,
                &format!(r#"{{"ok":false,"error":{}}}"#, json_string(&e.to_string())),
            )
        }
    }
}

fn handle_download(request: Request, cfg: &Config, url: &str) -> io::Result<()> {
    let name = match query_param(url, "name").and_then(|n| safe_filename(&n)) {
        Some(n) => n,
        None => {
            return respond_json(
                request,
                400,
                r#"{"ok":false,"error":"missing or invalid ?name="}"#,
            )
        }
    };

    let src = cfg.dir.join(&name);
    let file = match File::open(&src) {
        Ok(f) => f,
        Err(_) => {
            return respond_json(request, 404, r#"{"ok":false,"error":"not found"}"#)
        }
    };

    // from_file streams from disk and sets Content-Length from the file's length.
    let mut response = Response::from_file(file);
    for h in cors_headers() {
        response.add_header(h);
    }
    response.add_header(header("Content-Type", "application/octet-stream"));
    response.add_header(header(
        "Content-Disposition",
        &format!("attachment; filename=\"{}\"", name.replace('"', "")),
    ));
    request.respond(response)
}

// ---------------------------------------------------------------------------
// Streaming upload
// ---------------------------------------------------------------------------

enum UploadError {
    TooLarge,
    Io(io::Error),
}

fn stream_to_file(reader: &mut dyn Read, dest: &Path, max_bytes: u64) -> Result<u64, UploadError> {
    let mut file = File::create(dest).map_err(UploadError::Io)?;
    let mut buf = vec![0u8; CHUNK];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf).map_err(UploadError::Io)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(UploadError::TooLarge);
        }
        file.write_all(&buf[..n]).map_err(UploadError::Io)?;
    }
    file.flush().map_err(UploadError::Io)?;
    Ok(total)
}

// ---------------------------------------------------------------------------
// Responses / headers
// ---------------------------------------------------------------------------

fn cors_headers() -> Vec<Header> {
    vec![
        header("Access-Control-Allow-Origin", "*"),
        header("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
        header("Access-Control-Allow-Headers", "Content-Type, X-Filename"),
    ]
}

fn header(field: &str, value: &str) -> Header {
    // These are all static, well-formed header names/values, so the parse
    // cannot fail in practice; fall back to a harmless header if it ever does.
    Header::from_bytes(field.as_bytes(), value.as_bytes())
        .unwrap_or_else(|_| Header::from_bytes(&b"X-Note"[..], &b"header-error"[..]).unwrap())
}

fn respond_json(request: Request, status: u16, body: &str) -> io::Result<()> {
    let mut response = Response::from_string(body).with_status_code(StatusCode(status));
    for h in cors_headers() {
        response.add_header(h);
    }
    response.add_header(header("Content-Type", "application/json"));
    request.respond(response)
}

fn respond_text(request: Request, status: u16, body: &str) -> io::Result<()> {
    let mut response = Response::from_string(body).with_status_code(StatusCode(status));
    for h in cors_headers() {
        response.add_header(h);
    }
    response.add_header(header("Content-Type", "text/plain; charset=utf-8"));
    request.respond(response)
}

fn respond_empty(request: Request, status: u16) -> io::Result<()> {
    let mut response = Response::empty(StatusCode(status));
    for h in cors_headers() {
        response.add_header(h);
    }
    request.respond(response)
}

// ---------------------------------------------------------------------------
// Small helpers: headers, query parsing, filename safety, JSON escaping
// ---------------------------------------------------------------------------

fn content_length(request: &Request) -> Option<u64> {
    for h in request.headers() {
        if h.field.equiv("Content-Length") {
            return h.value.as_str().trim().parse::<u64>().ok();
        }
    }
    None
}

/// Pull a single query parameter out of a `/path?a=b&c=d` URL and percent-decode it.
fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(percent_decode(v));
        }
    }
    None
}

/// Minimal percent-decoder (handles %XX). encodeURIComponent never emits '+'
/// for spaces, so we don't treat '+' specially.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reduce an incoming name to a bare filename and reject anything that could
/// escape the exchange directory. Returns None if the name is unusable.
fn safe_filename(name: &str) -> Option<String> {
    // Take only the final path component, splitting on both separators.
    let base = name
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .trim();

    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    if base.contains('\0') {
        return None;
    }
    Some(base.to_string())
}

/// Escape a Rust string into a JSON string literal (including the quotes).
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

impl Config {
    fn load() -> Result<Config, String> {
        // Defaults.
        let mut max_mb: u64 = env_u64("FX_MAX_SIZE_MB").unwrap_or(500);
        let mut host: String = std::env::var("FX_HOST").unwrap_or_else(|_| "127.0.0.1".into());
        let mut port: u16 = env_u64("FX_PORT").map(|n| n as u16).unwrap_or(8765);
        let mut dir: PathBuf =
            PathBuf::from(std::env::var("FX_DIR").unwrap_or_else(|_| "exchange".into()));

        // CLI flags override env/defaults.
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_usage();
                    std::process::exit(0);
                }
                "--max-size-mb" => {
                    max_mb = next_value(&mut args, "--max-size-mb")?
                        .parse()
                        .map_err(|_| "--max-size-mb expects a whole number".to_string())?;
                }
                "--port" => {
                    port = next_value(&mut args, "--port")?
                        .parse()
                        .map_err(|_| "--port expects a number 1-65535".to_string())?;
                }
                "--host" => {
                    host = next_value(&mut args, "--host")?;
                }
                "--dir" => {
                    dir = PathBuf::from(next_value(&mut args, "--dir")?);
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        if max_mb == 0 {
            return Err("--max-size-mb must be at least 1".into());
        }

        Ok(Config {
            max_bytes: max_mb * 1024 * 1024,
            host,
            port,
            dir,
        })
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{flag} expects a value"))
}

fn env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok())
}

fn print_usage() {
    println!(
        "file-exchange-host — local HTTP file exchange for a browser extension

USAGE:
    file-exchange-host [OPTIONS]

OPTIONS:
    --max-size-mb <N>   Max upload size in MB      (default 500, env FX_MAX_SIZE_MB)
    --port <N>          TCP port to listen on      (default 8765, env FX_PORT)
    --host <ADDR>       Address to bind            (default 127.0.0.1, env FX_HOST)
    --dir <PATH>        Directory for exchanged files (default ./exchange, env FX_DIR)
    -h, --help          Print this help

EXAMPLES:
    file-exchange-host
    file-exchange-host --max-size-mb 250
    file-exchange-host --max-size-mb 1024 --port 9000 --dir /srv/exchange"
    );
}
