//! fx-native-host
//! --------------
//! A Chrome/Edge **native-messaging host**. Chrome launches this process and
//! speaks to it over stdio using the native-messaging framing:
//!
//!     [ 4-byte little-endian length ][ UTF-8 JSON message ]
//!
//! (Chrome uses the machine's native byte order; every supported target is
//! little-endian, so we read/write LE.)
//!
//! Message-size reality shapes the protocol:
//!   * host -> extension is capped at 1 MB, so downloads are streamed as many
//!     small `download_chunk` messages.
//!   * extension -> host allows up to 4 GB, but it is still base64 JSON, so
//!     uploads arrive chunked too.
//!
//! CRITICAL: stdout carries the protocol. Nothing may be printed to stdout
//! except framed messages — all logging goes to stderr.
//!
//! Protocol (every reply echoes an `id` when the request carried one):
//!   -> {"type":"config"}                         <- {"type":"config","maxSizeBytes":N,"dir":"..."}
//!   -> {"type":"list"}                           <- {"type":"list","files":[{"name","size"}]}
//!   -> {"type":"upload_begin","id","name","size"}<- {"type":"upload_ready","id"} | error
//!   -> {"type":"upload_chunk","id","data(b64)"}  (no per-chunk reply)
//!   -> {"type":"upload_end","id"}                <- {"type":"upload_ok","id","name","size"} | error
//!   -> {"type":"download_begin","id","name"}     <- {"type":"download_begin","id","size","chunkSize"}
//!                                                   then N x {"type":"download_chunk","id","seq","data(b64)"}
//!                                                   then {"type":"download_end","id"}
//!
//! Configuration (Chrome can't pass CLI flags, so use a config file or env):
//!   config file : <exe dir>/fx-config.json  or  $FX_CONFIG   -> {"maxSizeMb":500,"dir":"..."}
//!   env         : FX_MAX_SIZE_MB, FX_DIR
//!   CLI (manual): --max-size-mb N  --dir PATH  --config PATH   (unknown args ignored)
//! Precedence: CLI > config file > env > default.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};

/// Raw bytes per download chunk. base64 inflates ~33%, so 480 KiB -> ~640 KB
/// on the wire, comfortably under Chrome's 1 MB host->extension cap.
const DOWNLOAD_CHUNK: usize = 480 * 1024;

fn main() {
    let cfg = Config::load();
    if let Err(e) = fs::create_dir_all(&cfg.dir) {
        log(&format!("cannot create dir {:?}: {e}", cfg.dir));
    }
    log(&format!(
        "fx-native-host started | cap {} MB | dir {}",
        cfg.max_bytes / (1024 * 1024),
        cfg.dir.display()
    ));

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    let mut uploads: HashMap<String, Upload> = HashMap::new();

    loop {
        let msg = match read_message(&mut reader) {
            Ok(Some(v)) => v,
            Ok(None) => {
                log("stdin closed — exiting");
                break;
            }
            Err(e) => {
                log(&format!("read error: {e} — exiting"));
                break;
            }
        };

        if let Err(e) = handle(&msg, &cfg, &mut uploads, &mut writer) {
            log(&format!("handler error: {e}"));
            let id = msg.get("id").cloned().unwrap_or(Value::Null);
            let _ = write_message(&mut writer, &json!({"type":"error","id":id,"message":e}));
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

struct Upload {
    file: File,
    tmp: PathBuf,
    final_path: PathBuf,
    name: String,
    declared: u64,
    written: u64,
}

fn handle(
    msg: &Value,
    cfg: &Config,
    uploads: &mut HashMap<String, Upload>,
    out: &mut impl Write,
) -> Result<(), String> {
    let kind = msg.get("type").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned().unwrap_or(Value::Null);

    match kind {
        "config" => write_message(
            out,
            &json!({
                "type": "config",
                "id": id,
                "maxSizeBytes": cfg.max_bytes,
                "maxSizeMb": cfg.max_bytes / (1024 * 1024),
                "dir": cfg.dir.display().to_string(),
            }),
        )
        .map_err(io_str),

        "list" => {
            let files = list_files(&cfg.dir);
            write_message(out, &json!({"type":"list","id":id,"files":files})).map_err(io_str)
        }

        "upload_begin" => {
            let key = require_id(msg)?;
            let name = safe_filename(msg.get("name").and_then(Value::as_str).unwrap_or(""))
                .ok_or("invalid file name")?;
            let size = msg.get("size").and_then(Value::as_u64).unwrap_or(0);
            if size > cfg.max_bytes {
                return write_message(
                    out,
                    &json!({"type":"error","id":id,"message":"file exceeds cap",
                            "maxSizeBytes":cfg.max_bytes}),
                )
                .map_err(io_str);
            }
            let final_path = cfg.dir.join(&name);
            let tmp = cfg.dir.join(format!(".{}.part", key));
            let file = File::create(&tmp).map_err(io_str)?;
            uploads.insert(
                key.clone(),
                Upload { file, tmp, final_path, name: name.clone(), declared: size, written: 0 },
            );
            write_message(out, &json!({"type":"upload_ready","id":id})).map_err(io_str)
        }

        "upload_chunk" => {
            let key = require_id(msg)?;
            let data = msg.get("data").and_then(Value::as_str).ok_or("missing chunk data")?;
            let bytes = B64.decode(data).map_err(|e| format!("bad base64: {e}"))?;
            let up = uploads.get_mut(&key).ok_or("unknown upload id")?;
            up.written += bytes.len() as u64;
            if up.written > cfg.max_bytes {
                let tmp = up.tmp.clone();
                uploads.remove(&key);
                let _ = fs::remove_file(&tmp);
                return Err("file exceeds cap".into());
            }
            up.file.write_all(&bytes).map_err(io_str)
        }

        "upload_end" => {
            let key = require_id(msg)?;
            let mut up = uploads.remove(&key).ok_or("unknown upload id")?;
            up.file.flush().map_err(io_str)?;
            drop(up.file);
            fs::rename(&up.tmp, &up.final_path).map_err(io_str)?;
            log(&format!("received {} ({} bytes)", up.name, up.written));
            write_message(
                out,
                &json!({"type":"upload_ok","id":id,"name":up.name,"size":up.written}),
            )
            .map_err(io_str)
        }

        "download_begin" => {
            let name = safe_filename(msg.get("name").and_then(Value::as_str).unwrap_or(""))
                .ok_or("invalid file name")?;
            let path = cfg.dir.join(&name);
            let mut file = File::open(&path).map_err(|_| "file not found".to_string())?;
            let size = file.metadata().map_err(io_str)?.len();

            write_message(
                out,
                &json!({"type":"download_begin","id":id,"name":name,
                        "size":size,"chunkSize":DOWNLOAD_CHUNK}),
            )
            .map_err(io_str)?;

            let mut buf = vec![0u8; DOWNLOAD_CHUNK];
            let mut seq: u64 = 0;
            loop {
                let n = file.read(&mut buf).map_err(io_str)?;
                if n == 0 {
                    break;
                }
                let encoded = B64.encode(&buf[..n]);
                write_message(
                    out,
                    &json!({"type":"download_chunk","id":id,"seq":seq,"data":encoded}),
                )
                .map_err(io_str)?;
                seq += 1;
            }
            write_message(out, &json!({"type":"download_end","id":id})).map_err(io_str)?;
            log(&format!("sent {} ({} bytes)", name, size));
            Ok(())
        }

        other => write_message(
            out,
            &json!({"type":"error","id":id,"message":format!("unknown type: {other}")}),
        )
        .map_err(io_str),
    }
}

// ---------------------------------------------------------------------------
// Native-messaging framing
// ---------------------------------------------------------------------------

fn read_message(r: &mut impl Read) -> io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    if !read_full(r, &mut len_buf)? {
        return Ok(None); // clean EOF between messages
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let v = serde_json::from_slice(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(v))
}

/// Fill `buf` fully. Returns Ok(false) only if EOF happens *before any byte*
/// (a clean shutdown); a partial read is a protocol error.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut read = 0;
    while read < buf.len() {
        let n = r.read(&mut buf[read..])?;
        if n == 0 {
            if read == 0 {
                return Ok(false);
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        read += n;
    }
    Ok(true)
}

fn write_message(w: &mut impl Write, v: &Value) -> io::Result<()> {
    let data = serde_json::to_vec(v)?;
    let len = data.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&data)?;
    w.flush()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn list_files(dir: &Path) -> Vec<Value> {
    let mut items: Vec<(String, u64)> = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.ends_with(".part") {
                        continue; // in-progress uploads
                    }
                    items.push((name, meta.len()));
                }
            }
        }
    }
    items.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    items
        .into_iter()
        .map(|(name, size)| json!({"name":name,"size":size}))
        .collect()
}

fn require_id(msg: &Value) -> Result<String, String> {
    msg.get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "missing id".to_string())
}

/// Reduce to a bare filename and reject anything that could escape the dir.
fn safe_filename(name: &str) -> Option<String> {
    let base = name
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() || base == "." || base == ".." || base.contains('\0') {
        return None;
    }
    Some(base.to_string())
}

fn io_str(e: io::Error) -> String {
    e.to_string()
}

fn log(msg: &str) {
    // stderr only — stdout is reserved for the protocol.
    eprintln!("[fx-native-host] {msg}");
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

struct Config {
    max_bytes: u64,
    dir: PathBuf,
}

impl Config {
    fn load() -> Config {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));

        // Defaults.
        let mut max_mb: u64 = 500;
        let mut dir: PathBuf = exe_dir.join("exchange");

        // env overrides defaults
        if let Some(v) = env_u64("FX_MAX_SIZE_MB") {
            max_mb = v;
        }
        if let Ok(v) = std::env::var("FX_DIR") {
            dir = PathBuf::from(v);
        }

        // config file overrides env
        let cfg_path = std::env::var("FX_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| exe_dir.join("fx-config.json"));
        if let Ok(text) = fs::read_to_string(&cfg_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if let Some(n) = v.get("maxSizeMb").and_then(Value::as_u64) {
                    max_mb = n;
                }
                if let Some(d) = v.get("dir").and_then(Value::as_str) {
                    dir = PathBuf::from(d);
                }
            }
            log(&format!("loaded config {}", cfg_path.display()));
        }

        // CLI overrides everything (for manual runs; Chrome-supplied args ignored)
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--max-size-mb" if i + 1 < args.len() => {
                    if let Ok(n) = args[i + 1].parse() {
                        max_mb = n;
                    }
                    i += 1;
                }
                "--dir" if i + 1 < args.len() => {
                    dir = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
                "--config" if i + 1 < args.len() => {
                    if let Ok(text) = fs::read_to_string(&args[i + 1]) {
                        if let Ok(v) = serde_json::from_str::<Value>(&text) {
                            if let Some(n) = v.get("maxSizeMb").and_then(Value::as_u64) {
                                max_mb = n;
                            }
                            if let Some(d) = v.get("dir").and_then(Value::as_str) {
                                dir = PathBuf::from(d);
                            }
                        }
                    }
                    i += 1;
                }
                _ => {} // ignore unknown args (Chrome passes the origin + window handle)
            }
            i += 1;
        }

        if max_mb == 0 {
            max_mb = 500;
        }
        Config { max_bytes: max_mb * 1024 * 1024, dir }
    }
}

fn env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok())
}
