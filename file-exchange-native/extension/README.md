# File Exchange — native messaging, background transfers

Same protocol and Rust host as the plain native-messaging variant, but the
transfer engine lives in the **service worker + an offscreen document** instead
of the popup. **Closing the popup no longer aborts a transfer**, and reopening
it shows anything still in flight.

## How it's wired

```
┌────────┐  File → IndexedDB   ┌──────────────────┐  connectNative (stdio)  ┌──────────────┐
│ popup  │ ──────────────────► │ service worker   │ ◄────── chunked JSON ──► │ fx-native-   │
│ (UI)   │  job ticket (msg)   │ (transfer engine)│                         │ host (Rust)  │──► dir/*
└────────┘ ◄── progress msgs ──└───────┬──────────┘                         └──────────────┘
                                        │ blob → IndexedDB, "make-url"
                                        ▼
                                ┌──────────────────┐
                                │ offscreen doc    │  URL.createObjectURL → chrome.downloads
                                └──────────────────┘
```

Why each piece exists:

- **The port must outlive the popup.** MV3 popups are destroyed on close, taking
  their `connectNative` port with them. The worker can hold the port and stays
  alive while the port keeps exchanging messages during a transfer.
- **IndexedDB is the byte bus.** `chrome.runtime` messaging is JSON-only, so a
  500 MB File can't be sent to the worker in a message. The popup writes the
  File to IDB; the worker reads it back. Same trick returns a finished download
  to the offscreen doc.
- **The offscreen document saves downloads.** Service workers have no
  `URL.createObjectURL`; the offscreen doc (reason `BLOBS`) mints the object URL,
  then the worker calls `chrome.downloads.download`.

The Rust host is **identical** to the other native variant — only the extension
differs. Chunking, base64, and the 1 MB host→extension cap still apply (see that
README for the protocol table).

## Setup

Identical to the native variant:

1. `cd host && cargo build --release`
2. Load `extension/` unpacked, copy the extension ID.
3. Register the host: `install/install-windows.ps1 -ExtensionId <ID>` or
   `install/install-unix.sh <ID>`, then fully restart the browser.
4. Configure the cap via `fx-config.json` next to the exe
   (`{ "maxSizeMb": 500, "dir": "..." }`), or `FX_MAX_SIZE_MB` / `FX_DIR`.

Extra permissions this variant needs (already in its manifest): `offscreen`,
`downloads`, `storage` (plus `nativeMessaging`).

## Behaviour notes

- **Upload** survives popup close: the File is in IDB and the worker streams it.
- **Download** survives popup close: the worker receives, assembles, and saves
  via the offscreen doc + `chrome.downloads` (the file lands in your Downloads
  folder).
- **One transfer at a time.** All port use is serialized on one promise chain, so
  concurrent jobs queue rather than interleave on the shared stdio pipe. The
  Transfers panel shows `queued` / `%` / `done` / error per job.
- **Worker lifetime.** Chrome keeps the worker alive while the port is actively
  exchanging messages; a continuous chunk stream qualifies. A transfer that
  stalls for a long time with no traffic could in theory let the worker idle out
  — not a concern for a steady stream, but worth knowing.

## Not verified in a browser

I couldn't run any of this here (no Chrome, and no Rust toolchain to build the
host). The JS is written to MV3 APIs but leans on three behaviours worth
confirming on your machine:

1. `connectNative` in the service worker staying alive across a full large
   transfer via port traffic.
2. `chrome.downloads.download` accepting a blob URL created in the offscreen
   document (the documented `BLOBS` use case, but test it).
3. IndexedDB round-tripping a 500 MB File/Blob between popup → worker → offscreen
   (fine in principle; disk space and memory are the practical limits).

If any of these misbehaves, tell me what you see and I'll adjust. And for
half-gigabyte files specifically, the local-HTTP host remains the least fussy
option.
