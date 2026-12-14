# AIDLP Product Owner Assessment & Business Utility Verdict

- **Date:** 1 Dec 2026 (IST)
- **Audited repo:** `mohitshahdadpuri/ai-dlp` (`main` @ `439eeb5`, 11 commits on 22 Nov 2026; squashed clean re-publication of `aidlp-buildathon`'s `ai-dlp-Dev/`, 59 commits over 18–22 Nov 2026)
- **Scope:** Candid, read-only Product Owner audit of real business utility, codebase maturity, competitive positioning, and whether/how to pursue AIDLP further.

> **Status note (14 Dec 2026):** this assessment describes the repo as of
> 1 Dec 2026. Since then, PRs #8 to #19 changed several things it reports as
> current: GitHub Actions CI now runs the JS and Rust tests; `/api/text`, the
> ClamAV path and the three prototype folders were removed; prompts now fail
> closed (`ALLOW_SEND_ON_SCAN_FAILURE` and `ALLOW_UPLOAD_ON_SCAN_FAILURE` are
> gone, uploads follow the `files.onUnscannable` policy); the admin console
> needs a sign-in and the audit log takes events only with the
> `AIDLP_INGEST_TOKEN` key; password, API key, JWT and private key detectors
> were added; built-in sites are now ChatGPT, Claude, Gemini and Grok.
> The market and positioning analysis below is unchanged.

---

## Immediate Security Hygiene Flag (Action Regardless of Pursuing)

The live POC console at `https://aidlp-console.vercel.app` is currently exposed on the public internet with authentication disabled (`ai-dlp-server/server.js` POC mode, `CORS: *`, a hardcoded default admin password, and ephemeral `os.tmpdir()` storage on Vercel). Unauthenticated `GET` requests to `/api/policies`, `/api/history`, and `/api/stats` succeed today, and write routes (`PATCH /api/policies`, `DELETE /api/history`) are open in code. The repo's own `admin-dashboard-test.js` 401 check fails because auth was removed for the demo.

**Recommendation:** Lock down or take down the public Vercel demo deployment immediately, regardless of whether AIDLP is pursued or parked.

---

## 1. Real Business Utility & Codebase Reality

### Market & Buyer Reality
- **The problem is real and funded.** Employees pasting client PII, financials, or source code into consumer GenAI tools is an active budget item for mid-market and enterprise security teams (~$100–$200/user/yr; $30K+ typical enterprise ACVs).
- **The enterprise browser-AI DLP category has already consolidated.**
  - **LayerX:** Akamai agreed to acquire it for ~$205M (May 2026; ~$10M ARR). Now sold as Akamai Workforce Protector (~$8.50/user/mo, 50-user minimum).
  - **Prompt Security:** Acquired by SentinelOne (~$180–$250M, Aug/Sep 2025). Now SentinelOne AI Usage Control.
  - **Harmonic Security:** Raised $50M Series B (Oct 2026, $76M total; $163/user/yr Explore tier with 200-user minimum).
  - **Other well-funded incumbents:** WitnessAI ($58M, Jan 2026), Lasso Security ($30M Series A, Sep 2026), Cyberhaven ($1B valuation, ChatGPT/Claude Enterprise compliance-API integrations), and Nightfall.
  - **Native platform controls:** Microsoft Purview endpoint DLP, Edge for Business inline prompt blocking, Chrome Enterprise Premium paste/upload blocking, and ChatGPT/Claude Enterprise Compliance APIs cover "good enough" enforcement for managed enterprise fleets.
  - **Free / OSS consumer tier:** Blankit, PrivacyScrubber (WebAssembly OCR + reversible tokens), and PII Shield already cover basic single-user redaction.
- **Takeaway:** A solo or small indie team cannot win head-to-head as a generic enterprise AI DLP platform. The real unmet wedge is **fully local, India-aware AI privacy for regulated SMBs** (10–150 seats) that lack M365 E5 Purview or $30K+ security budgets and refuse to route client prompts through a third-party US cloud proxy.

### Codebase Inventory (Actual vs. Docs)
- **Chrome/Edge MV3 extension (`ai-dlp-capture/`, ~16.7k LOC):** Content script injection on 11 AI hosts, 6 site adapters (only ChatGPT is `verified: true`; 5 are best-effort), heuristic + visual fallback locators, floating review console, send/Enter/paste/file gating, opt-in MAIN-world fetch/XHR backstop for ChatGPT & Claude.
- **Rust native messaging host (`aidlp-sanitizer/`, ~12.6k LOC):** `AIDLPAssist.exe` (WiX MSI, Windows-focused). Scans text, Office docs (`docx`/`xlsx`/`pptx`/`odf`), PDFs, zips, and images (PaddleOCR via ONNX Runtime) plus a local Ollama `gemma3:4b` LLM judge (`src/llm.rs`).
- **Policy & audit server (`ai-dlp-server/`, ~1.7k LOC Express 5 + vanilla-JS admin console):** Policies, audit history, CSV export, stats, `/api/text`, `/api/file` (ClamAV).
- **Unwired prototypes:** `aidlp-file-scanner/`, `file-exchange-native/`, `file-exchange-sample/`.
- **Docs drift:** Root `README.md` references nonexistent `server/`, `extension/`, and `ai-dlp-spike-day0/` folders; `ai-dlp-capture/HOW-IT-WORKS.md` still claims the extension is passive.

### What Is Genuinely Differentiated / Production-Worthy
1. **True local-first prompt path:** Behavioral tests (`native-text-test.js`) verify prompts never leave the machine and a missing native host does not fall back to posting prompts to the policy server.
2. **Layered detection with real eval discipline:** India-centric regexes (PAN, Aadhaar, GSTIN, IFSC, UPI, +91 phone) paired with a local, JSON-schema-constrained `gemma3:4b` judge that deterministically re-locates values in the source text (never trusting model offsets), deterministic FP filters (`plausible_llm_value`), and candid benchmark write-ups (`eval/results.md`).
3. **Non-trivial browser & host engineering:** Send-button/Enter gating and replay, paste holds (≥2,000 chars), file-input/drop pull-back with 4 MB chunking to the Rust host, PaddleOCR ONNX image scanning, fail-closed sanitization on PDFs/images/archives, panic-unwinding host, pinned extension IDs, and real behavioral test coverage (~577+ JS tests and 37/37 server tests passing; ~80 Rust `#[test]` functions exist).

### Hackathon / Prototype Gaps & Production Blockers
- **Security & enterprise controls:** Open server/demo (auth disabled, `CORS: *`, hardcoded default password, failing 401 test); `ALLOW_SEND_ON_SCAN_FAILURE` and `ALLOW_UPLOAD_ON_SCAN_FAILURE` default to `true`; user-editable server URL in the extension popup (no `storage.managed`/MDM); no SSO, RBAC, multi-tenancy, user identity, or SIEM export; `/api/text` still writes raw prompts to `text.log` if called.
- **Detection accuracy:** No checksum validation (no Luhn for cards, no Verhoeff for Aadhaar — bare shape regexes only); **no secret, API-key, JWT, private-key, or entropy detectors**; 16–21% clean-prompt false positives on the harder 55-prompt eval set; 7.2s cold-start latency vs. 4s gate timeout.
- **Deployment & UX friction:** Windows-only MSI in practice; requires ~2.9 GB resident Ollama `gemma3:4b` per laptop (heavy for SMB fleet rollout); 5 of 6 site adapters are unverified and brittle to DOM changes; replace tokens are one-way (no response-side token rehydration); no CI/CD; not Chrome Web Store ready (`<all_urls>`, pinned public key, no privacy policy).

---

## 2. Verdict: Should It Be Pursued Further?

- **Hard NO** to pursuing AIDLP as a broad "enterprise AI DLP platform." Competing against Akamai/LayerX, SentinelOne/Prompt Security, Harmonic, Cyberhaven, Microsoft Purview, and Chrome Enterprise Premium is a losing battle on enterprise sales motion, MDM/SSO surface area, and distribution.
- **Conditional YES** — **only** as a narrow, India-first / regulated-SMB zero-cloud AI privacy wedge, **parked until after GOTD ships (Dec 9)**, and strictly gated on customer discovery before investing more engineering time.

---

## 3. Concrete Playbook (If Pursued)

### Positioning
**"Zero-cloud, India-aware AI privacy & DPDP guard for regulated SMBs."**  
Stops PAN, Aadhaar, GSTIN, bank/UPI details, client PDFs/Excel sheets, and credentials from leaking into ChatGPT, Claude, Gemini, or Copilot — without sending a single prompt to any third-party cloud.

### ICP & Distribution
- **Target ICP:** Indian CA/tax/audit firms, boutique law practices, healthcare/diagnostic clinics, and fintech/BPO ops teams (10–150 seats) running Windows + Chrome/Edge.
- **Distribution:**
  - Founder-led outreach in Indian CA, legal, and fintech communities + local IT/MSP partners.
  - Bottom-up Chrome Web Store freemium wedge: free single-user local guard -> paid team policy & audit console (~$5–$8/seat/mo, far below enterprise $30K+ minimums).

### Prove First & Kill Criterion (Before Writing Code)
Run **5–10 structured discovery conversations** with decision-makers in Indian CA, legal, healthcare, or fintech/BPO firms to validate:
1. Whether AI-prompt/file data leakage is a paid pain point (vs. a nice-to-have).
2. Whether Windows + Chrome/Edge covers their actual fleet.
3. Willingness to pay for a local guard + lightweight audit log.

- **Kill criterion:** If 5–10 target ICP conversations yield **zero committed paid pilots** (e.g., ₹25k–₹50k/yr or $5–$8/seat), stop active product development and keep `ai-dlp` as an open-source portfolio showcase.

### Cut List
Drop immediately to shrink surface area and maintenance drag:
- Unwired prototype directories: `aidlp-file-scanner/`, `file-exchange-native/`, `file-exchange-sample/`.
- Server-side `/api/text` raw prompt logging endpoint.
- Server-side ClamAV path.
- Stale README/deck claims and any "enterprise DLP platform" positioning.

### 2–4 Week Hardening Roadmap (Only After Pilot Commitment)
1. **Lock down security & state:** Re-enable server authentication, remove the hardcoded default password, replace `/tmp` JSON storage with a real DB (SQLite/Postgres), restore the failing 401 test, enforce `storage.managed` for the server URL, and default fail-closed per policy.
2. **Fix detection precision:** Add Verhoeff (Aadhaar) and Luhn (cards) checksums, tighten PAN/GSTIN/IFSC validation, add secret/API-key/JWT/entropy detectors, and drive clean-prompt false positives on the hard 55-prompt eval set from 16–21% down to <3%.
3. **Eliminate the 2.9 GB Ollama rollout tax:** Replace or bundle a lightweight embedded ONNX NER/classifier inside the Rust host (which already ships ONNX Runtime for PaddleOCR) or support a single shared office LAN/Tailscale inference box so SMBs do not manage Ollama on every laptop.
4. **Shipping basics:** Verify all 6 site adapters (ChatGPT, Claude, Gemini, Copilot, DeepSeek, Grok), add GitHub Actions CI for JS and Rust tests, and publish a Chrome Web Store listing with a privacy policy.
