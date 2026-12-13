/**
 * Floating AI DLP console.
 * ---------------------------------------------------------------------------
 * Three states, in the PrettyPrompt style:
 *
 *   collapsed  a draggable round button carrying the AI DLP shield mark
 *      ↓ click
 *   icons      the button expands into a bar with two icons
 *                🕘 action history      🛡 applied policies
 *      ↓ click an icon
 *   panel      that section, with a back arrow to the icons
 *
 * Everything lives in a shadow root, so the host page's CSS cannot reach in and
 * ours cannot leak out — these sites restyle aggressively.
 *
 * Icons are INLINE SVG, never <img>. An <img> pointing at a chrome-extension://
 * or data: URL is subject to the host page's CSP, and pages like M365 ship a
 * strict one (plus Trusted Types) that would blank the logo. Inline SVG fetches
 * nothing, so there is nothing to block.
 *
 * UX rule: collapsed by default, never modal, never steals focus, and only the
 * button/panel take pointer events.
 */
(() => {
  'use strict';

  const HOST_ID = '__aidlp_console__';
  const POS_KEY = 'aidlp_panel_pos';
  const SEEN_KEY = 'aidlp_last_seen';
  // Neutral accent for the product's own chrome; red only where it means
  // danger (a block, a destructive button).
  const ACCENT = '#2563EB';
  const DANGER = '#D93025';

  const LLM_DETECTORS = new Set([
    'PersonName', 'Address', 'Organization', 'DateOfBirth',
    'BankAccount', 'MedicalInfo', 'OtherPII',
    'CredentialsAndSecrets', 'SourceCode', 'InternalInfrastructure',
    'FinancialData', 'CorporateStrategy', 'LegalAndContractual',
    'SecurityAndVulnerability'
  ]);

  // "Offline" means the model was asked and did not answer. 'disabled' is a
  // deliberate setting (or a host that predates the LLM) and 'ok' is fine, so
  // neither earns the note.
  const llmOffline = (status) => status === 'timeout' || status === 'down';
  const OFFLINE_NOTE = 'LLM offline, pattern checks only';
  // The local host reports llm.missingModels when the tiered/ner engine started
  // without its GLiNER (Tier 1) or MiniLM (Tier 2) model. Pattern checks still
  // run, so this is a quiet note, not a warning.
  const MODEL_LABELS = { gliner: 'GLiNER', minilm: 'MiniLM' };
  const missingModelsOf = (llm) => (llm && Array.isArray(llm.missingModels)
    ? llm.missingModels.filter((m) => typeof m === 'string' && m) : []);
  const modelNote = (missing) => {
    if (!missing || !missing.length) return '';
    const names = missing.map((m) => MODEL_LABELS[m] || m).join(' + ');
    return `<div class="model-note" role="note" title="The local engine is running without ${esc(names)}; ` +
      `place the model files beside AIDLPAssist.exe to restore full detection.">` +
      `<span class="model-dot"></span>Reduced detection: ${esc(names)} model missing</div>`;
  };

  // Which detector found a text finding. File findings carry no source and
  // get no tag: "Pattern" would be wrong for a malware or type block.
  function sourceTag(item) {
    if (item.source === 'llm') return 'Gemma (local)';
    const pol = !item.source && P() && typeof P().policyFor === 'function' ? P().policyFor(item.category) : null;
    if (!item.source && (LLM_DETECTORS.has(item.category) || (pol && (pol.llmPrompt || pol.custom)))) {
      return 'Gemma (local)';
    }
    return item.source === 'regex' ? 'Pattern' : '';
  }

  let host = null, root = null, ui = null;
  let mode = 'collapsed';                 // collapsed | icons | panel
  let section = 'history';                // history | policies
  let liveStatus = null;                  // { text, tone }
  let lastLlmStatus = null;               // ok | timeout | down | disabled
  let lastMissingModels = null;           // e.g. ['gliner'], from the latest scan
  let detailId = null;                    // policy or history entry being examined
  let adminDrawer = null;                 // null | 'create' | 'upload'
  let lastHistory = [];                   // last rendered list, for detail lookup

  // Actions recorded since the history was last opened. This drives the dot on
  // the history icon and the badge on the logo, so both mean "new since you
  // last looked" rather than "has ever happened" — an indicator that never
  // clears is one people stop reading. Backed by a timestamp in storage so it
  // survives a page reload.
  let unseen = 0;

  const P = () => globalThis.AIDLP_POLICY;

  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

  const timeAgo = (ts) => {
    const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return new Date(ts).toLocaleDateString();
  };

  // ---- inline icons ------------------------------------------------------
  const SVG = {
    logo: `<svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true">
             <path d="M12 2.8 20 6v5.8c0 4.6-3.2 8.1-8 9.9-4.8-1.8-8-5.3-8-9.9V6z" fill="${ACCENT}"/>
             <circle cx="12" cy="10.4" r="2" fill="#fff"/>
             <path d="M12 12v3.4" stroke="#fff" stroke-width="2" stroke-linecap="round"/>
           </svg>`,
    history: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none"
                   stroke="currentColor" stroke-width="1.9" stroke-linecap="round">
                <circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>
              </svg>`,
    policies: `<svg viewBox="0 0 24 24" width="18" height="18" fill="none"
                    stroke="currentColor" stroke-width="1.9" stroke-linejoin="round">
                 <path d="M12 3.2 19 6v5.6c0 4.2-2.9 7.4-7 9.2-4.1-1.8-7-5-7-9.2V6z"/>
                 <path d="M9 12l2.2 2.2L15.2 10" stroke-linecap="round"/>
               </svg>`,
    back: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
                stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
             <path d="M14.5 5.5 8 12l6.5 6.5"/>
           </svg>`,
    close: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
                 stroke-width="2" stroke-linecap="round">
              <path d="M6 6l12 12M18 6L6 18"/>
            </svg>`,
    // 6-dot grip: the ONLY drag handle, so clicking never has to be
    // distinguished from dragging.
    grip: `<svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor" aria-hidden="true">
             <circle cx="5" cy="4" r="1.5"/><circle cx="11" cy="4" r="1.5"/>
             <circle cx="5" cy="8" r="1.5"/><circle cx="11" cy="8" r="1.5"/>
             <circle cx="5" cy="12" r="1.5"/><circle cx="11" cy="12" r="1.5"/>
           </svg>`
  };

  const CSS = `
  :host { all: initial; }
  * { box-sizing: border-box; font-family: -apple-system, "Segoe UI", system-ui, sans-serif; }
  .wrap { position: fixed; right: 18px; bottom: 18px; z-index: 2147483647;
          display: flex; flex-direction: column; align-items: flex-end; gap: 10px; }

  /* ---- the dock: [ logo | …icons… | grip ] ---------------------------- */
  .dock { display: flex; align-items: stretch; background: #fff; border-radius: 12px;
          border: 1px solid rgba(0,0,0,.10); box-shadow: 0 4px 16px rgba(0,0,0,.16);
          overflow: hidden; height: 42px; }
  .cell { width: 44px; border: 0; background: transparent; cursor: pointer;
          display: flex; align-items: center; justify-content: center; position: relative;
          color: #3c4043; padding: 0; flex: 0 0 auto; }
  .cell + .cell, .grip { border-left: 1px solid rgba(0,0,0,.10); }
  .cell:hover { background: rgba(0,0,0,.05); }
  .cell.on { background: rgba(37,99,235,.10); color: ${ACCENT}; }

  /* The icons are always in the DOM so their width can be transitioned;
     collapsed they are zero-width, invisible and unclickable. Re-rendering
     them into existence would give nothing to animate from. */
  .cell.icon { width: 0; opacity: 0; pointer-events: none; border-left-width: 0;
               transition: width .18s cubic-bezier(.2,.8,.3,1), opacity .14s ease,
                           border-left-width .18s; }
  .dock.expanded .cell.icon { width: 44px; opacity: 1; pointer-events: auto;
                              border-left-width: 1px; }
  .cell.icon svg { transform: scale(.7); opacity: 0; transition: transform .18s ease .04s, opacity .14s ease .04s; }
  .dock.expanded .cell.icon svg { transform: none; opacity: 1; }
  .cell .dot { position: absolute; top: 8px; right: 9px; width: 6px; height: 6px;
               border-radius: 50%; background: ${ACCENT}; }
  .cell .badge { position: absolute; top: 4px; right: 4px; min-width: 15px; height: 15px;
                 border-radius: 8px; background: ${ACCENT}; color: #fff; font-size: 9px;
                 font-weight: 700; display: flex; align-items: center; justify-content: center;
                 padding: 0 3px; }

  /* the ONLY drag handle */
  .grip { width: 34px; display: flex; align-items: center; justify-content: center;
          cursor: grab; color: #9aa0a6; touch-action: none; user-select: none; }
  .grip:hover { background: rgba(0,0,0,.05); color: #5f6368; }
  .grip:active { cursor: grabbing; }

  .ring { position: absolute; inset: 4px; border-radius: 50%; border: 2px solid transparent; }
  .ring.busy { border-top-color: #1a73e8; animation: spin .8s linear infinite; }
  .ring.blocked { border-color: ${DANGER}; }
  .ring.ok { border-color: #12805c; }
  .ring.warn { border-color: #b7791f; }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* ---- the section panel ---------------------------------------------
     The panel opens in the CENTRE of the viewport, not beside the dock: at
     372px wide it was cramped against an edge, and the dock can be dragged
     anywhere, so "next to the dock" meant the panel landed somewhere different
     every time. A fixed, full-viewport stage holds it in the middle.

     The stage does NOT take pointer events — only the panel does. That keeps
     the console non-modal: a click anywhere else still reaches the host page
     (and trips the outside-click dismiss) instead of hitting a scrim. */
  .stage { position: fixed; inset: 0; display: flex; align-items: center;
           justify-content: center; pointer-events: none; z-index: 1; }
  .panel { width: 372px; display: flex; flex-direction: column; pointer-events: auto;
           background: #fff; color: #1f2328; border-radius: 12px; overflow: hidden;
           border: 1px solid rgba(0,0,0,.10); box-shadow: 0 18px 50px rgba(0,0,0,.24);
           animation: flyToCentre .26s cubic-bezier(.2,.8,.3,1); }

  /* --fx/--fy are set in JS to the dock's offset from the centre of the
     screen, so the panel appears to grow out of the icon that was clicked and
     travel to the middle, wherever the dock happens to be sitting. */
  @keyframes flyToCentre {
    from { opacity: 0; transform: translate(var(--fx, 0px), var(--fy, 0px)) scale(.25); }
    60%  { opacity: 1; }
    to   { opacity: 1; transform: translate(0, 0) scale(1); }
  }

  /* Respect the OS setting — motion here is decoration, not information. */
  @media (prefers-reduced-motion: reduce) {
    .panel { animation: none; }
    .cell.icon, .cell.icon svg { transition: none; }
  }
  .head { display: flex; align-items: center; gap: 8px; padding: 10px 12px;
          border-bottom: 1px solid rgba(0,0,0,.08); }
  .head .t { font-size: 13px; font-weight: 600; flex: 1; }
  .hbtn { background: none; border: 0; color: #5f6368; cursor: pointer; padding: 4px;
          display: flex; align-items: center; border-radius: 6px; }
  .hbtn:hover { background: rgba(0,0,0,.06); color: #1f2328; }

  .status { padding: 7px 12px; font-size: 12px; display: flex; align-items: center; gap: 8px;
            border-bottom: 1px solid rgba(0,0,0,.08); color: #3c4043; background: #f8f9fa; }
  .sdot { width: 8px; height: 8px; border-radius: 50%; background: #1a73e8; flex: 0 0 auto; }
  .sdot.blocked { background: ${DANGER}; }
  .sdot.ok { background: #12805c; }
  .sdot.warn { background: #b7791f; }

  .body { overflow-y: auto; padding: 8px 12px; font-size: 12px; }
  .row { padding: 8px 0; border-bottom: 1px solid rgba(0,0,0,.06); }
  .row:last-child { border-bottom: 0; }
  .l1 { display: flex; align-items: center; gap: 6px; }
  .tag { font-size: 10px; padding: 1px 6px; border-radius: 4px; font-weight: 700;
         text-transform: uppercase; letter-spacing: .02em; }
  .tag.block { background: #fde8ea; color: #b3151f; }
  .tag.redact { background: #fef2d6; color: #8a5a00; }
  /* Distinct from redact: the value is gone either way, but 'replace' leaves a
     readable placeholder behind, which is a materially different outcome for
     anyone reading the prompt afterwards. */
  .tag.replace { background: #efe6fb; color: #6b3fa0; }
  .tag.warn { background: #e5efff; color: #1a56b8; }
  .tag.allow { background: #e3f4ec; color: #12805c; }
  .tag.override { background: #fdf0e1; color: #9a5b00; }
  .tag.src-llm { background: #e8f0fe; color: #1967d2; font-weight: 600; text-transform: none; letter-spacing: normal; }
  .tag.src-pattern { background: #f1f3f4; color: #5f6368; font-weight: 600; text-transform: none; letter-spacing: normal; }
  .offline-note { font-size: 11px; color: #8a5a00; background: #fffbe6; padding: 6px 12px; border-bottom: 1px solid rgba(0,0,0,.06); display: flex; align-items: center; gap: 6px; }
  .offline-dot { width: 6px; height: 6px; border-radius: 50%; background: #ea8600; flex: 0 0 auto; }
  .model-note { font-size: 11px; color: #5f6368; background: #f6f7f9; padding: 5px 12px; border-bottom: 1px solid rgba(0,0,0,.06); display: flex; align-items: center; gap: 6px; }
  .model-dot { width: 6px; height: 6px; border-radius: 50%; background: #9aa0a6; flex: 0 0 auto; }
  .when { margin-left: auto; color: #9aa0a6; font-size: 11px; }
  .l2 { color: #5f6368; margin-top: 3px; }
  .empty { color: #9aa0a6; text-align: center; padding: 26px 8px; line-height: 1.6; }

  .prow { display: flex; align-items: center; gap: 8px; padding: 5px 0; }
  .prow .name { flex: 1; }
  .note { color: #9aa0a6; font-size: 11px; display: block; }
  select, input[type=text] { background: #fff; color: #1f2328; font-size: 12px;
    border: 1px solid rgba(0,0,0,.18); border-radius: 6px; padding: 4px 6px; }
  .sec { margin: 12px 0 6px; font-size: 11px; text-transform: uppercase;
         letter-spacing: .06em; color: #9aa0a6; font-weight: 600; }
  .sw { display: flex; align-items: center; gap: 8px; padding: 5px 0; }
  .sw input { accent-color: ${ACCENT}; }
  .foot { display: flex; gap: 8px; align-items: center; padding: 10px 12px;
          border-top: 1px solid rgba(0,0,0,.08); }
  .foot-note { flex: 1; font-size: 11px; color: #9aa0a6; }

  /* clickable rows + detail view */
  .row.pol, .row.hist { cursor: pointer; border-radius: 6px; padding: 8px 6px; margin: 0 -6px; }
  .row.pol:hover, .row.hist:hover { background: #f1f3f4; }
  .nm { font-weight: 600; }
  .muted { color: #9aa0a6; }
  .mono { font-family: ui-monospace, Consolas, monospace; font-size: 11px; }
  .dtl-h { font-size: 14px; font-weight: 600; margin-bottom: 4px; }
  .dtl-sub { color: #5f6368; margin-bottom: 10px; line-height: 1.5; }
  .kv { display: flex; align-items: center; gap: 8px; padding: 5px 0; border-bottom: 1px solid rgba(0,0,0,.05); }
  /* Direct child only. The toggle's track and knob are spans too, and the
     96px key-column width was landing on them — the track has no width of its
     own (it stretches on inset:0), so it inherited 96px and rendered as a
     pill nearly three times its intended size. */
  .kv > span { width: 96px; color: #9aa0a6; flex: 0 0 auto; }
  .kv b { font-weight: 600; }
  .kv b.ok { color: #12805c; }
  .chips { display: flex; flex-wrap: wrap; gap: 5px; }
  .chip .ia { font-weight: 700; text-transform: uppercase; font-size: 9px; letter-spacing: .04em; }
  .chip { background: #f1f3f4; border: 1px solid rgba(0,0,0,.08); border-radius: 5px;
          padding: 2px 7px; font-size: 11px; }
  .scope-note { color: #5a6475; font-size: 11.5px; padding: 2px 2px 8px; }
  .warnbar { background: #fef2d6; color: #8a5a00; border-radius: 6px; padding: 7px 9px;
             margin-bottom: 8px; line-height: 1.45; }
  .empty.err b { color: #b3151f; }
  .btn { flex: 1; background: #fff; color: #1f2328; border: 1px solid rgba(0,0,0,.18);
         border-radius: 8px; padding: 7px 0; font-size: 12px; cursor: pointer; }
  .btn:hover { background: #f1f3f4; }
  .btn.danger { color: ${DANGER}; }

  /* ---- admin toggle ---------------------------------------------------- */
  /* A real checkbox so it is focusable and reachable by keyboard; the visual
     track is the ::before/::after of the label beside it. */
  .tgl { position: relative; width: 28px; height: 16px; flex: 0 0 auto; margin-left: 6px; }
  .tgl input { position: absolute; inset: 0; width: 100%; height: 100%; margin: 0;
               opacity: 0; cursor: pointer; z-index: 2; }
  /* Sized explicitly rather than relying on inset:0, so a width rule from
     whatever container it sits in can't stretch it again. */
  .tgl .track { position: absolute; left: 0; top: 0; width: 28px; height: 16px;
                border-radius: 16px; background: #c7cad1;
                transition: background .18s ease; pointer-events: none; }
  .tgl .knob { position: absolute; top: 2px; left: 2px; width: 12px; height: 12px;
               border-radius: 50%; background: #fff; box-shadow: 0 1px 2px rgba(0,0,0,.28);
               transition: transform .18s cubic-bezier(.2,.8,.3,1); pointer-events: none; }
  .tgl input:checked ~ .track { background: #12805c; }
  .tgl input:checked ~ .knob { transform: translateX(12px); }
  .tgl input:disabled { cursor: progress; }
  .tgl input:disabled ~ .track { opacity: .55; }
  .tgl input:focus-visible ~ .track { outline: 2px solid #1a73e8; outline-offset: 2px; }

  .act { font: inherit; font-size: 10.5px; border-radius: 6px; padding: 2px 4px;
         border: 1px solid rgba(0,0,0,.18); background: #fff; color: #1f2328;
         margin-left: 6px; flex: 0 0 auto; cursor: pointer; max-width: 84px; }
  .act:disabled { opacity: .55; cursor: progress; }
  .act:focus-visible { outline: 2px solid #1a73e8; outline-offset: 1px; }

  .rolebar { display: flex; align-items: center; gap: 6px; padding: 7px 12px;
             font-size: 11px; background: #f1f3f4; color: #5f6368;
             border-bottom: 1px solid rgba(0,0,0,.08); flex-wrap: wrap; }
  .rolebar .pill { background: ${ACCENT}; color: #fff; border-radius: 4px;
                   padding: 1px 6px; font-weight: 700; text-transform: uppercase;
                   letter-spacing: .04em; font-size: 9px; }
  .adm-actions { display: flex; gap: 5px; width: 100%; margin-top: 4px; }
  .adm-btn { font: inherit; font-size: 10.5px; padding: 3px 8px; border-radius: 6px;
             border: 1px solid rgba(0,0,0,.18); background: #fff; color: #1f2328; cursor: pointer; }
  .adm-btn:hover { background: #e8eefc; border-color: ${ACCENT}; color: ${ACCENT}; }
  .adm-btn.on { background: ${ACCENT}; border-color: ${ACCENT}; color: #fff; }
  .adm-drawer { background: #f8faff; border: 1px solid rgba(37,99,235,.22); border-radius: 8px;
                padding: 8px; margin: 8px 0; display: flex; flex-direction: column; gap: 6px; }
  .adm-drawer input, .adm-drawer select, .adm-drawer textarea {
    width: 100%; font: inherit; font-size: 11.5px; border: 1px solid rgba(0,0,0,.18);
    border-radius: 6px; padding: 4px 6px; background: #fff; color: #1f2328; }
  .adm-drawer textarea { min-height: 48px; resize: vertical; }
  .promptbox { background: #f8faff; border: 1px dashed rgba(37,99,235,.32); border-radius: 6px;
               padding: 6px 8px; font-size: 11px; color: #1f2328; margin-top: 6px; line-height: 1.45; }
  .savemsg { margin-left: auto; font-size: 11px; }
  .savemsg.err { color: #b3151f; }
  .savemsg.ok { color: #12805c; }
  `;

  function ensure() {
    if (host && host.isConnected) return true;
    if (!document.body) return false;

    host = document.createElement('div');
    host.id = HOST_ID;
    root = host.attachShadow({ mode: 'open' });

    const style = document.createElement('style');
    style.textContent = CSS;
    root.appendChild(style);

    ui = document.createElement('div');
    ui.className = 'wrap';
    root.appendChild(ui);

    document.body.appendChild(host);
    restorePosition();
    return true;
  }

  // ---- dragging ----------------------------------------------------------
  // Only the grip drags. Because the drag handle and the click targets are
  // different elements, there is no need to guess whether a pointer-down was a
  // click or the start of a drag.
  function makeDraggable(handle) {
    if (!handle) return;
    let sx = 0, sy = 0, ox = 0, oy = 0, down = false;

    // Track the DOCK's position, not the wrapper's: the wrapper grows when the
    // panel opens, so dragging by its rect would make the dock jump.
    handle.addEventListener('pointerdown', (e) => {
      down = true;
      const d = dockRect();
      sx = e.clientX; sy = e.clientY; ox = d.left; oy = d.top;
      try { handle.setPointerCapture(e.pointerId); } catch (_) {}
      e.preventDefault();
    });

    handle.addEventListener('pointermove', (e) => {
      if (!down) return;
      applyPosition(ox + e.clientX - sx, oy + e.clientY - sy);   // clamps internally
    });

    const end = () => {
      if (!down) return;
      down = false;
      const d = dockRect();
      try {
        chrome.storage.local.set({ [POS_KEY]: { left: Math.round(d.left), top: Math.round(d.top) } });
      } catch (_) {}
    };
    handle.addEventListener('pointerup', end);
    handle.addEventListener('pointercancel', end);
  }

  // Where the DOCK currently sits. Everything anchors off the dock, never the
  // wrapper — the wrapper's size changes when the panel opens, and anchoring to
  // that would make the dock jump.
  function dockRect() {
    const d = ui && ui.querySelector('.dock');
    const r = d && d.getBoundingClientRect();
    return { w: (r && r.width) || 120, h: (r && r.height) || 42,
             left: r ? r.left : 0, top: r ? r.top : 0 };
  }

  /**
   * Anchor to whichever corner the dock is nearest — on BOTH axes.
   *
   * A fixed element shrink-wraps its content, so it grows away from whichever
   * edge it is pinned by. Pinned by `left`/`top`, opening the panel pushes it
   * right and down, straight off-screen from the default bottom-right spot.
   * So: pin by `right` on the right half, by `bottom` on the lower half, and
   * flip the column order so the panel lands in the free space rather than
   * over the edge.
   */
  function applyPosition(left, top) {
    const d = dockRect();

    // Keep the dock itself fully on screen.
    const l = Math.max(4, Math.min(window.innerWidth - d.w - 4, left));
    const t = Math.max(4, Math.min(window.innerHeight - d.h - 4, top));

    const onRight = (l + d.w / 2) > window.innerWidth / 2;
    const onBottom = (t + d.h / 2) > window.innerHeight / 2;

    if (onRight) {
      ui.style.right = Math.round(window.innerWidth - (l + d.w)) + 'px';
      ui.style.left = 'auto';
      ui.style.alignItems = 'flex-end';
    } else {
      ui.style.left = Math.round(l) + 'px';
      ui.style.right = 'auto';
      ui.style.alignItems = 'flex-start';
    }

    if (onBottom) {
      // Dock pinned to the bottom; the panel opens upward above it.
      ui.style.bottom = Math.round(window.innerHeight - (t + d.h)) + 'px';
      ui.style.top = 'auto';
      ui.style.flexDirection = 'column';
    } else {
      // Dock pinned to the top; DOM order is [panel, dock], so reversing puts
      // the dock on top and grows the panel downward into the free space.
      ui.style.top = Math.round(t) + 'px';
      ui.style.bottom = 'auto';
      ui.style.flexDirection = 'column-reverse';
    }

    // No .left/.top classes any more: the rules that used them styled the
    // corner-anchored panel, and the panel is centred now. The dock's own
    // anchoring is done with the inline styles set above.
    fitPanel();
  }

  // The panel is centred in the viewport, so it is bounded by the window rather
  // than by whatever room happens to be left beside the dock.
  function fitPanel() {
    const panel = ui && ui.querySelector('.panel');
    if (!panel) return;
    panel.style.maxHeight = Math.max(220, Math.round(window.innerHeight - 48)) + 'px';
  }

  // Distance from the dock to the centre of the screen, handed to the keyframe
  // as --fx/--fy so the panel flies out of the icon that was clicked. Measured
  // after the panel is in the DOM but before it paints.
  function setFlightOrigin() {
    const panel = ui && ui.querySelector('.panel');
    if (!panel) return;
    const d = dockRect();
    const pr = panel.getBoundingClientRect();
    // Where the panel's own centre currently is, vs where the dock's centre is.
    const dx = (d.left + d.w / 2) - (pr.left + pr.width / 2);
    const dy = (d.top + d.h / 2) - (pr.top + pr.height / 2);
    panel.style.setProperty('--fx', Math.round(dx) + 'px');
    panel.style.setProperty('--fy', Math.round(dy) + 'px');
  }

  function restorePosition() {
    try {
      chrome.storage.local.get([POS_KEY], (res) => {
        const p = res && res[POS_KEY];
        // applyPosition clamps, so a position saved on a larger window is fine.
        if (p && typeof p.left === 'number' && typeof p.top === 'number') {
          applyPosition(p.left, p.top);
        }
      });
    } catch (_) {}
  }

  // A resized window can strand it off-screen; re-anchor from where it is.
  window.addEventListener('resize', () => {
    if (!ui) return;
    const d = dockRect();
    applyPosition(d.left, d.top);
  });

  // ---- rendering ---------------------------------------------------------
  // The dock is always [ logo ][ …icons… ][ grip ]. The grip is the drag
  // handle in every state; everything to its left is clickable.
  // Icons are always present so they can be animated open; `.expanded` on the
  // dock is what reveals them.
  function dockHtml() {
    const n = unseen;
    const tone = liveStatus ? liveStatus.tone : '';
    const expanded = mode !== 'collapsed';

    return `<div class="dock">
              <button class="cell" data-logo="1" title="AI DLP">
                <span class="ring ${esc(tone)}"></span>
                ${SVG.logo}
                ${!expanded && n ? `<span class="badge">${n > 99 ? '99+' : n}</span>` : ''}
              </button>
              <button class="cell icon ${section === 'history' && mode === 'panel' ? 'on' : ''}"
                      data-go="history" title="Action history">
                ${SVG.history}${n ? '<span class="dot"></span>' : ''}
              </button>
              <button class="cell icon ${section === 'policies' && mode === 'panel' ? 'on' : ''}"
                      data-go="policies" title="Applied policies">${SVG.policies}</button>
              <div class="grip" title="Drag to move">${SVG.grip}</div>
            </div>`;
  }

  // Add `.expanded` on the NEXT frame. Applying it in the same tick as the
  // innerHTML write gives the browser no start value to transition from, so the
  // icons would just appear.
  function animateDock() {
    const dock = ui.querySelector('.dock');
    if (!dock) return;
    if (mode === 'collapsed') { dock.classList.remove('expanded'); return; }
    requestAnimationFrame(() => {
      const d = ui.querySelector('.dock');
      if (d) d.classList.add('expanded');
    });
  }

  function wireDock() {
    makeDraggable(ui.querySelector('.grip'));

    const logo = ui.querySelector('[data-logo]');
    if (logo) logo.addEventListener('click', () => {
      mode = mode === 'collapsed' ? 'icons' : 'collapsed';
      render();
    });

    ui.querySelectorAll('[data-go]').forEach((b) => b.addEventListener('click', () => {
      // Clicking the open section's icon closes it again.
      detailId = null;                       // never carry a detail across tabs
      if (mode === 'panel' && section === b.dataset.go) mode = 'icons';
      else {
        section = b.dataset.go;
        mode = 'panel';
        if (section === 'policies' && P() && Date.now() - (P().policies().fetchedAt || 0) > 2000) {
          P().refreshPolicies({ silent: true });
        }
      }
      render();
    }));
  }

  function render() {
    if (!ensure()) return;

    if (mode !== 'panel') {
      ui.innerHTML = dockHtml();
      wireDock();
    animateDock();
      return;
    }

    ui.innerHTML =
      `<div class="stage">
         <div class="panel">
           <div class="head">
             <button class="hbtn" data-back="1" title="Back">${SVG.back}</button>
             <span class="t">${section === 'history' ? 'Action history' : 'Applied policies'}</span>
             <button class="hbtn" data-close="1" title="Close">${SVG.close}</button>
           </div>
           ${liveStatus ? `<div class="status"><span class="sdot ${esc(liveStatus.tone)}"></span>${esc(liveStatus.text)}</div>` : ''}
           <div class="body"></div>
           <div class="foot"></div>
         </div>
       </div>
       ${dockHtml()}`;

    ui.querySelector('[data-back]').addEventListener('click', () => {
      // Back steps out of a detail first, then out of the panel.
      if (detailId) { detailId = null; render(); return; }
      mode = 'icons';
      render();
    });
    ui.querySelector('[data-close]').addEventListener('click', () => {
      detailId = null; mode = 'collapsed'; render();
    });
    wireDock();
    animateDock();

    fitPanel();               // bound the panel to the viewport
    setFlightOrigin();        // aim the open animation at the dock
    if (section === 'history') renderHistory();
    else renderPolicies();
  }

  // Reached from every path that shows the history, so the indicator clears
  // whichever way the user got here.
  function markSeen() {
    if (unseen === 0) return;
    unseen = 0;
    try { chrome.storage.local.set({ [SEEN_KEY]: Date.now() }); } catch (_) {}

    // Repaint the dock without re-entering render() — we are inside it.
    const dot = ui.querySelector('.cell.icon .dot');
    if (dot) dot.remove();
    const badge = ui.querySelector('.cell .badge');
    if (badge) badge.remove();
  }

  function loadUnseen() {
    try {
      chrome.storage.local.get([SEEN_KEY, P().HISTORY_KEY], (res) => {
        const lastSeen = (res && res[SEEN_KEY]) || 0;
        const list = (res && res[P().HISTORY_KEY]) || [];
        unseen = list.filter((h) => (h.at || 0) > lastSeen).length;
        render();
      });
    } catch (_) { /* no storage */ }
  }

  function renderHistory() {
    const body = ui.querySelector('.body');
    const foot = ui.querySelector('.foot');
    markSeen();

    if (detailId) {
      const e = (lastHistory || []).find((x) => (x.clientId || x.id) === detailId);
      if (!e) { detailId = null; return renderHistory(); }

      const when = new Date(e.at || Date.now());
      const isOfflineEntry = !!(e.llm && llmOffline(e.llm.status));
      body.innerHTML = `
        <div class="dtl">
          <div class="dtl-h"><span class="tag ${esc(mapTag(e))}">${esc(e.type || '—')}</span> ${esc(e.status || '')}</div>
          ${isOfflineEntry ? `<div class="offline-note"><span class="offline-dot"></span>${OFFLINE_NOTE} (${esc(e.llm.status)})</div>` : ''}
          ${modelNote(missingModelsOf(e.llm))}
          <div class="kv"><span>When</span><b>${esc(when.toLocaleString())}</b></div>
          <div class="kv"><span>Application</span><b>${esc(e.tool || '—')}</b></div>
          <div class="kv"><span>Trigger</span><b>${esc(e.event || '—')}</b></div>
          <div class="kv"><span>Policy</span><b>${e.policyName ? esc(e.policyName) : '<span class="muted">no specific policy</span>'}</b></div>
          <div class="kv"><span>Sent</span><b>${e.sent === false ? 'No' : 'Yes'}</b></div>
          <div class="kv"><span>Source</span><b>${e.source === 'backend' ? 'Backend record' : 'This session'}</b></div>
          <div class="sec">Findings</div>
          <div class="chips">${(e.items || []).length
              ? e.items.map((i) => {
                  const tag = sourceTag(i);
                  const tagHtml = tag
                    ? `<span class="tag ${tag === 'Pattern' ? 'src-pattern' : 'src-llm'}">${tag}</span> `
                    : '';
                  return `<span class="chip">${tagHtml}${i.count}× ${esc(i.category)}${
                    i.action ? ` · <b class="ia">${esc(i.action)}</b>` : ''}</span>`;
                }).join('')
              : '<span class="muted">none</span>'}</div>
          ${(e.items || []).some((i) => i.overridden) ? `<div class="sec">Kept by the user</div>${
              e.items.filter((i) => i.overridden).map((i) => `<div class="l2">${i.count}× ${esc(i.category)}${
                (i.reasons || []).length ? ` — “${esc(i.reasons.join('”, “'))}”` : ''}</div>`).join('')}` : ''}
          ${e.detail ? `<div class="sec">Detail</div><div class="l2">${esc(e.detail)}</div>` : ''}
        </div>`;
      foot.innerHTML = `<button class="btn" data-backdetail="1">Back to history</button>`;
      foot.querySelector('[data-backdetail]').addEventListener('click', () => { detailId = null; renderHistory(); });
      return;
    }

    body.innerHTML = `<div class="empty">Loading history…</div>`;

    P().loadHistory().then((res) => {
      if (!body.isConnected) return;
      lastHistory = res.entries;

      // The status of the most recent scan: this session's if there was one,
      // else the newest history entry that recorded it. Never an older entry
      // over a newer one, or one outage would keep the note up for good.
      const latestLlm = (res.entries || []).find((x) => x && x.llm && x.llm.status);
      const llmNow = lastLlmStatus || (latestLlm ? latestLlm.llm.status : null);
      const offlineBanner = (llmOffline(llmNow)
        ? `<div class="offline-note"><span class="offline-dot"></span>${OFFLINE_NOTE}</div>`
        : '') + modelNote(lastMissingModels || (latestLlm ? missingModelsOf(latestLlm.llm) : []));

      const banner = res.remoteStatus === 'error'
        ? `<div class="warnbar">Earlier history unavailable — ${esc(res.error || 'service unreachable')}.
             Showing this session only.</div>`
        : res.remoteStatus === 'admin-only'
          ? `<div class="scope-note">This device's history</div>`
          : '';

      if (!res.entries.length) {
        body.innerHTML = offlineBanner + banner + `<div class="empty">
            <b>No actions yet</b><br>
            <span class="muted">Anything done to your prompts or files will be listed here.</span>
          </div>`;
        return;
      }

      body.innerHTML = offlineBanner + banner + res.entries.map((e) => {
        // Several policies can act on one prompt with different actions, and the
        // single type tag can only show one of them. Name the action per finding
        // when they differ.
        const acts = new Set((e.items || []).map((i) => i.action).filter(Boolean));
        const what = (e.items || []).map((i) => {
          const tag = sourceTag(i);
          const act = i.overridden ? ' (kept by you)' : acts.size > 1 && i.action ? ` (${esc(i.action)})` : '';
          return `${i.count}× ${esc(i.category)}${tag ? ` [${tag}]` : ''}${act}`;
        }).join(', ');
        return `<div class="row hist" data-h="${esc(e.clientId || e.id || '')}">
            <div class="l1">
              <span class="tag ${esc(mapTag(e))}">${esc(e.type || 'scan')}</span>
              <span class="nm">${esc(e.tool || '')} · ${esc(e.event || '')}</span>
              <span class="when">${esc(timeAgo(e.at || Date.now()))}</span>
            </div>
            <div class="l2">${esc(e.status || '')}${what ? ' — ' + what : ''}${e.policyName ? ` · ${esc(e.policyName)}` : ''}</div>
          </div>`;
      }).join('');

      body.querySelectorAll('[data-h]').forEach((el) =>
        el.addEventListener('click', () => {
          if (!el.dataset.h) return;
          detailId = el.dataset.h;
          renderHistory();
        }));
    });

    // Set now, not when history arrives: the footer must not keep the last
    // section's buttons while the list loads.
    foot.innerHTML = `<button class="btn danger" data-clear="1">Clear history</button>`;
    foot.querySelector('[data-clear]').addEventListener('click', () => {
      P().clearHistory().then(() => {
        unseen = 0;
        lastHistory = [];
        try { chrome.storage.local.set({ [SEEN_KEY]: Date.now() }); } catch (_) {}
        render();
      });
    });
  }

  // Action type -> the colour it is shown in.
  function mapTag(e) {
    if (e.type === 'block') return 'block';
    if (e.type === 'redaction') return 'redact';
    if (e.type === 'replacement') return 'replace';
    if (e.type === 'detection') return 'warn';
    if (e.type === 'override') return 'override';
    return 'allow';
  }

  // Detectors that describe a FILE rather than text. 'redact' and 'replace'
  // are meaningless for these — there is no prompt to rewrite — and choosing
  // one silently stops the file being blocked at all, which reads as the
  // toggle being broken. So those options are not offered.
  const FILE_DETECTORS = new Set(['infected file', 'blocked file type']);

  function isFilePolicy(pol) {
    return (pol.detectors || []).some((d) => FILE_DETECTORS.has(String(d).toLowerCase()));
  }

  function actionsFor(pol) {
    return isFilePolicy(pol)
      ? ['block', 'warn', 'allow']
      : ['block', 'redact', 'replace', 'warn', 'allow'];
  }

  // What each action does, in the dropdown's tooltip — 'redact' vs 'replace' is
  // not self-evident from the word alone.
  const ACTION_HELP = {
    block: 'Refuse to send the prompt',
    redact: 'Delete the value from the prompt',
    replace: 'Swap the value for a placeholder, keeping the sentence readable',
    warn: 'Flag it but send unchanged',
    allow: 'Do nothing'
  };

  // Whether a USER may keep an original this policy masked. Text policies only:
  // a file verdict has no original for the user to put back.
  const OVERRIDE_HELP = {
    never: 'The policy is final: users cannot keep the original',
    justify: 'Users may keep the original after giving a reason',
    allow: 'Users may keep the original with one click'
  };
  const overrideOf = (pol) => (['never', 'justify', 'allow'].includes(pol.override) ? pol.override : null);

  function overrideSelectHtml(pol) {
    const cur = overrideOf(pol) || 'never';
    const opts = ['never', 'justify', 'allow'].map((o) =>
      `<option value="${esc(o)}"${o === cur ? ' selected' : ''}>${esc(o)}</option>`).join('');
    return `<select class="act" data-ovr="${esc(pol.id)}" title="${esc(OVERRIDE_HELP[cur])}"
              aria-label="User override for ${esc(pol.name)}">${opts}</select>`;
  }

  function wireOverrides(scope) {
    scope.querySelectorAll('[data-ovr]').forEach((sel) => {
      sel.addEventListener('click', (e) => e.stopPropagation());
      sel.addEventListener('mousedown', (e) => e.stopPropagation());
      sel.addEventListener('change', () => {
        const id = sel.dataset.ovr;
        const next = sel.value;
        const before = overrideOf(P().policies().list.find((x) => x.id === id) || {}) || 'never';
        sel.disabled = true;
        setSaveMsg('Saving…', '');
        P().setPolicyOverride(id, next).then((res) => {
          sel.disabled = false;
          if (res.ok) {
            renderPolicies();
            setSaveMsg(`Saved — user override ${next}`, 'ok');
          } else {
            sel.value = before;
            setSaveMsg(`Not saved: ${res.error || 'failed'}`, 'err');
          }
        });
      });
    });
  }

  function actionSelectHtml(pol) {
    const opts = actionsFor(pol).map((a) =>
      `<option value="${esc(a)}"${a === pol.action ? ' selected' : ''}>${esc(a)}</option>`).join('');
    return `<select class="act" data-act="${esc(pol.id)}"
              title="${esc(ACTION_HELP[pol.action] || 'What happens on a match')}"
              aria-label="Action for ${esc(pol.name)}">${opts}</select>`;
  }

  function wireActions(scope) {
    scope.querySelectorAll('[data-act]').forEach((sel) => {
      // Inside a clickable row: without this, opening the dropdown also opens
      // the detail view behind it.
      sel.addEventListener('click', (e) => e.stopPropagation());
      sel.addEventListener('mousedown', (e) => e.stopPropagation());

      sel.addEventListener('change', () => {
        const id = sel.dataset.act;
        const next = sel.value;
        const before = (P().policies().list.find((x) => x.id === id) || {}).action;
        sel.disabled = true;
        setSaveMsg('Saving…', '');

        P().setPolicyAction(id, next).then((res) => {
          sel.disabled = false;
          if (res.ok) {
            renderPolicies();                     // rebuilds the footer
            setSaveMsg(`Saved — ${next}`, 'ok');
          } else {
            sel.value = before;                   // setPolicy already rolled back
            setSaveMsg(`Not saved: ${res.error || 'failed'}`, 'err');
          }
        });
      });
    });
  }

  // One switch, rendered only for admins. `data-toggle` carries the policy id;
  // the click handler stops propagation so flipping a switch does not also open
  // the row's detail view.
  function toggleHtml(pol) {
    return `<label class="tgl" data-toggle="${esc(pol.id)}" title="${pol.status === 'active' ? 'Disable' : 'Enable'} this policy">
              <input type="checkbox" ${pol.status === 'active' ? 'checked' : ''}
                     aria-label="Enable ${esc(pol.name)}">
              <span class="track"></span><span class="knob"></span>
            </label>`;
  }

  // Shared by the list and the detail view.
  function wireToggles(scope) {
    scope.querySelectorAll('[data-toggle]').forEach((label) => {
      const input = label.querySelector('input');

      // The label wraps the input, so a click here would otherwise bubble to
      // the row and open the detail view behind the switch.
      label.addEventListener('click', (e) => e.stopPropagation());

      input.addEventListener('change', () => {
        const id = label.dataset.toggle;
        const next = input.checked ? 'active' : 'inactive';
        input.disabled = true;
        setSaveMsg('Saving…', '');

        P().setPolicyStatus(id, next).then((res) => {
          input.disabled = false;
          if (res.ok) {
            // Repaint FIRST — it rebuilds the footer, so a message set before
            // this would be wiped by its own success.
            renderPolicies();
            setSaveMsg(`Saved — ${next}`, 'ok');
          } else {
            // setPolicyStatus already rolled the value back; put the switch
            // where the data now says it is rather than where the click left it.
            input.checked = !input.checked;
            setSaveMsg(`Not saved: ${res.error || 'failed'}`, 'err');
          }
        });
      });
    });
  }

  function setSaveMsg(text, tone) {
    const el = ui && ui.querySelector('.savemsg');
    if (el) { el.textContent = text; el.className = `savemsg ${tone || ''}`; }
  }

  function renderPolicies() {
    const body = ui.querySelector('.body');
    const foot = ui.querySelector('.foot');
    const r = P().policies();
    const admin = P().isAdmin();

    // Detail view for one policy.
    if (detailId) {
      const pol = r.list.find((x) => x.id === detailId);
      if (!pol) { detailId = null; return renderPolicies(); }

      body.innerHTML = `
        <div class="dtl">
          <div class="dtl-h">${esc(pol.name)}</div>
          <div class="dtl-sub">${esc(pol.description || '')}</div>
          <div class="kv"><span>Category</span><b>${esc(pol.category || '—')}</b></div>
          <div class="kv"><span>Status</span><b class="${pol.status === 'active' ? 'ok' : 'muted'}">${esc(pol.status)}</b>
            ${admin ? toggleHtml(pol) : ''}</div>
          <div class="kv"><span>Action</span><b><span class="tag ${esc(pol.action)}">${esc(pol.action)}</span></b>
            ${admin ? actionSelectHtml(pol) : ''}</div>
          ${isFilePolicy(pol) ? '' : `<div class="kv"><span>User override</span><b title="${esc(OVERRIDE_HELP[overrideOf(pol) || 'never'])}">${esc(overrideOf(pol) || 'never')}</b>
            ${admin ? overrideSelectHtml(pol) : ''}</div>`}
          <div class="kv"><span>Policy ID</span><b class="mono">${esc(pol.id)}</b></div>
          ${pol.placeholder ? `<div class="kv"><span>Placeholder</span><b class="mono">[${esc(pol.placeholder)}_xxxxxx]</b></div>` : ''}
          ${pol.llmPrompt ? `<div class="sec">Ollama Extraction Rule</div><div class="promptbox">${esc(pol.llmPrompt)}</div>` : ''}
          <div class="sec">Detects</div>
          <div class="chips">${(pol.detectors || []).map((d) => `<span class="chip">${esc(d)}</span>`).join('') || '<span class="muted">none</span>'}</div>
        </div>`;
      foot.innerHTML = `<span class="savemsg"></span>` +
        `${admin && pol.custom ? `<button class="btn danger" data-delpol="${esc(pol.id)}">Delete</button>` : ''}` +
        `<button class="btn" data-backdetail="1">Back to policies</button>`;
      foot.querySelector('[data-backdetail]').addEventListener('click', () => { detailId = null; renderPolicies(); });
      const delBtn = foot.querySelector('[data-delpol]');
      if (delBtn && typeof P().deletePolicy === 'function') {
        delBtn.addEventListener('click', () => {
          delBtn.disabled = true;
          setSaveMsg('Deleting…', '');
          P().deletePolicy(pol.id).then((res) => {
            if (res && res.ok) {
              detailId = null;
              renderPolicies();
              setSaveMsg('Deleted', 'ok');
            } else {
              delBtn.disabled = false;
              setSaveMsg(`Not deleted: ${(res && res.error) || 'failed'}`, 'err');
            }
          });
        });
      }
      if (admin) { wireToggles(body); wireActions(body); wireOverrides(body); }
      return;
    }

    if (r.status === 'loading' || r.status === 'idle') {
      body.innerHTML = `<div class="empty">Loading policies…</div>`;
    } else if (r.status === 'error') {
      // A failed policy fetch must say so plainly: the extension is still
      // enforcing built-in defaults, and hiding that would be misleading.
      body.innerHTML = `<div class="empty err">
          <b>Policies unavailable</b><br>${esc(r.error || 'the policy service could not be reached')}<br>
          <span class="muted">Built-in default rules are being enforced meanwhile.</span>
        </div>`;
    } else if (r.status === 'empty') {
      body.innerHTML = `<div class="empty">
          <b>No policies apply</b><br>
          <span class="muted">The service returned no policies for this user or application.</span>
        </div>`;
    } else {
      const groups = new Map();
      for (const pol of r.list) {
        const g = pol.category || 'Other';
        if (!groups.has(g)) groups.set(g, []);
        groups.get(g).push(pol);
      }

      // Admins get a standing reminder that edits here are live for everyone,
      // plus quick drawers to define or upload custom Ollama restrictions.
      const bar = admin
        ? `<div class="rolebar"><span class="pill">Admin</span>
             Edits apply to all users and sync to Ollama.
             <div class="adm-actions">
               <button type="button" class="adm-btn ${adminDrawer === 'create' ? 'on' : ''}" data-admdrawer="create">+ Ollama Rule</button>
               <button type="button" class="adm-btn ${adminDrawer === 'upload' ? 'on' : ''}" data-admdrawer="upload">Upload Rules</button>
               <button type="button" class="adm-btn" data-dashboard="1">Dashboard</button>
             </div>
           </div>`
        : '';

      const createDrawer = admin && adminDrawer === 'create'
        ? `<div class="adm-drawer" data-drawer="create">
             <b>New Ollama Policy Restriction</b>
             <input type="text" data-f="name" placeholder="Policy name (e.g. Project Codenames)">
             <div style="display:flex;gap:6px">
               <input type="text" data-f="detector" placeholder="Detector (e.g. ProjectCodename)">
               <input type="text" data-f="placeholder" placeholder="Label (CODENAME)" style="max-width:110px">
             </div>
             <select data-f="action">
               <option value="block">block — refuse send</option>
               <option value="replace" selected>replace — mask token</option>
               <option value="redact">redact — remove span</option>
               <option value="warn">warn — alert only</option>
             </select>
             <textarea data-f="prompt" placeholder="Ollama extraction instruction (what to detect verbatim)"></textarea>
             <input type="text" data-f="example" placeholder="Optional example: text | exact value">
             <div style="display:flex;gap:6px">
               <button type="button" class="adm-btn on" data-savecustom="1">Save Policy</button>
               <button type="button" class="adm-btn" data-closedrawer="1">Cancel</button>
             </div>
           </div>`
        : '';

      const uploadDrawer = admin && adminDrawer === 'upload'
        ? `<div class="adm-drawer" data-drawer="upload">
             <b>Upload Ollama Rules (.json / .txt)</b>
             <input type="file" data-f="file" accept=".json,.txt">
             <textarea data-f="rules" placeholder="Detector | action | extraction instruction"></textarea>
             <div style="display:flex;gap:6px">
               <button type="button" class="adm-btn on" data-uploadrules="1">Upload &amp; Enforce</button>
               <button type="button" class="adm-btn" data-closedrawer="1">Cancel</button>
             </div>
           </div>`
        : '';

      body.innerHTML = bar + createDrawer + uploadDrawer + [...groups.entries()].map(([cat, list]) => `
        <div class="sec">${esc(cat)}</div>
        ${list.map((pol) => `
          <div class="row pol" data-pol="${esc(pol.id)}">
            <div class="l1">
              <span class="tag ${esc(pol.action)}">${esc(pol.action)}</span>
              <span class="nm">${esc(pol.name)}</span>
              <span class="when">${pol.status === 'active' ? '' : 'inactive'}</span>
              ${admin ? actionSelectHtml(pol) : ''}
              ${admin ? toggleHtml(pol) : ''}
            </div>
            <div class="l2">${esc(pol.description || '')}</div>
          </div>`).join('')}
      `).join('');

      body.querySelectorAll('[data-pol]').forEach((el) =>
        el.addEventListener('click', () => { detailId = el.dataset.pol; renderPolicies(); }));

      if (admin) {
        wireToggles(body);
        wireActions(body);
        body.querySelectorAll('[data-admdrawer]').forEach((btn) =>
          btn.addEventListener('click', () => {
            adminDrawer = adminDrawer === btn.dataset.admdrawer ? null : btn.dataset.admdrawer;
            renderPolicies();
          }));
        body.querySelectorAll('[data-closedrawer]').forEach((btn) =>
          btn.addEventListener('click', () => { adminDrawer = null; renderPolicies(); }));
        const dashBtn = body.querySelector('[data-dashboard]');
        if (dashBtn) {
          dashBtn.addEventListener('click', () => {
            try { chrome.runtime.sendMessage({ type: 'AI_DLP_OPEN_DASHBOARD' }); } catch (_) {}
          });
        }
        const saveCustomBtn = body.querySelector('[data-savecustom]');
        if (saveCustomBtn && typeof P().createPolicy === 'function') {
          saveCustomBtn.addEventListener('click', () => {
            const box = body.querySelector('[data-drawer="create"]');
            const name = box.querySelector('[data-f="name"]').value.trim();
            const detector = box.querySelector('[data-f="detector"]').value.trim();
            const placeholder = box.querySelector('[data-f="placeholder"]').value.trim();
            const action = box.querySelector('[data-f="action"]').value;
            const llmPrompt = box.querySelector('[data-f="prompt"]').value.trim();
            const exRaw = box.querySelector('[data-f="example"]').value.trim();
            if (!name || !detector || !llmPrompt) {
              return setSaveMsg('Name, detector & prompt required', 'err');
            }
            const llmExamples = [];
            if (exRaw.includes('|')) {
              const i = exRaw.lastIndexOf('|');
              const t = exRaw.slice(0, i).trim();
              const v = exRaw.slice(i + 1).trim();
              if (t && v) llmExamples.push({ text: t, value: v });
            }
            saveCustomBtn.disabled = true;
            setSaveMsg('Saving…', '');
            P().createPolicy({
              name, detectors: [detector], placeholder: placeholder || undefined,
              action, override: 'justify', status: 'active', llmPrompt, llmExamples
            }).then((res) => {
              saveCustomBtn.disabled = false;
              if (res && res.ok) {
                adminDrawer = null;
                renderPolicies();
                setSaveMsg(`Added ${name}`, 'ok');
              } else {
                setSaveMsg(`Not saved: ${(res && res.error) || 'sign in as admin in popup'}`, 'err');
              }
            });
          });
        }
        const uploadBtn = body.querySelector('[data-uploadrules]');
        if (uploadBtn && typeof P().uploadPolicies === 'function') {
          const box = body.querySelector('[data-drawer="upload"]');
          const fileInput = box.querySelector('[data-f="file"]');
          const rulesBox = box.querySelector('[data-f="rules"]');
          fileInput.addEventListener('change', async () => {
            const f = fileInput.files && fileInput.files[0];
            if (f) rulesBox.value = await f.text();
          });
          uploadBtn.addEventListener('click', () => {
            const raw = rulesBox.value.trim();
            if (!raw) return setSaveMsg('Paste rules or pick a file', 'err');
            let payload;
            if (raw.startsWith('{') || raw.startsWith('[')) {
              try {
                const parsed = JSON.parse(raw);
                payload = Array.isArray(parsed) ? { policies: parsed } : parsed;
              } catch (err) {
                return setSaveMsg('Invalid JSON: ' + err.message, 'err');
              }
            } else {
              payload = { text: raw };
            }
            uploadBtn.disabled = true;
            setSaveMsg('Uploading…', '');
            P().uploadPolicies(payload).then((res) => {
              uploadBtn.disabled = false;
              if (res && res.ok) {
                adminDrawer = null;
                renderPolicies();
                setSaveMsg(`Imported ${res.imported} rule(s)`, 'ok');
              } else {
                setSaveMsg(`Upload failed: ${(res && res.error) || 'sign in as admin in popup'}`, 'err');
              }
            });
          });
        }
      }
    }

    const when = r.fetchedAt ? `v${r.version ?? '?'} · ${timeAgo(r.fetchedAt)}` : '';
    foot.innerHTML = `<span class="foot-note">${esc(when)}</span>
                      <span class="savemsg"></span>
                      <button class="btn" data-refresh="1">Refresh</button>`;
    foot.querySelector('[data-refresh]').addEventListener('click', () => {
      P().refreshPolicies().then(render);
    });
  }

  // ---- dismiss on outside interaction ------------------------------------
  // Registered at load, which is BEFORE content.js adds its own capture-phase
  // click handlers — content.js calls stopImmediatePropagation() on send-button
  // clicks, and a listener added later would never see those.
  //
  // composedPath() is essential: an event inside a shadow root is retargeted to
  // the host, so `e.target` would report our own panel as the page and close it
  // the moment anyone touched a dropdown.
  function isInsideConsole(e) {
    if (!host) return false;
    const path = typeof e.composedPath === 'function' ? e.composedPath() : [];
    return path.includes(host) || path.includes(root);
  }

  function dismiss() {
    if (mode === 'collapsed') return;
    mode = 'collapsed';
    render();
  }

  document.addEventListener('pointerdown', (e) => {
    if (mode === 'collapsed') return;
    if (isInsideConsole(e)) return;
    dismiss();
  }, true);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') dismiss();
  }, true);

  // ---- API used by content.js -------------------------------------------
  let hideTimer = null;

  const api = {
    mount() {
      if (!P() || !P().get().showPanel) return;
      const start = () => {
        render();
        loadUnseen();
        // Pull the authoritative policy set. Enforcement falls back to the
        // built-in defaults until (or unless) this lands.
        P().refreshPolicies().then(render);

        // The role is set from the toolbar popup, a different context. Without
        // this the toggles would only appear after a page reload. Also re-render
        // when background policy refreshes update the active policy set.
        let lastKey = `${P().role()}:${P().policies().version}`;
        P().onChange(() => {
          const nextKey = `${P().role()}:${P().policies().version}`;
          if (nextKey === lastKey) return;
          lastKey = nextKey;
          if (mode === 'panel' && section === 'policies' && !adminDrawer) renderPolicies();
        });
      };
      if (ensure()) start();
      else document.addEventListener('DOMContentLoaded', () => { if (ensure()) start(); });
    },

    // Transient line: spinner ring while scanning, coloured ring after. Visible
    // on the collapsed button, so nothing has to be open to see it.
    status(text, tone) {
      liveStatus = text ? { text, tone: tone || 'busy' } : null;
      render();
      clearTimeout(hideTimer);
      if (text && tone && tone !== 'busy') {
        hideTimer = setTimeout(() => { liveStatus = null; render(); },
          tone === 'blocked' || tone === 'warn' ? 6000 : 2200);
      }
    },

    // Record one decision. Categories and counts only — never the values.
    record(entry) {
      if (entry && entry.llm && entry.llm.status) {
        lastLlmStatus = entry.llm.status;
        lastMissingModels = missingModelsOf(entry.llm);
      }
      // Only actions worth reviewing raise the indicator; a clean prompt
      // sailing through is not news.
      if (['block', 'redact', 'replace', 'warn'].includes(entry.action)) {
        // Already looking at the history? It is seen as it arrives.
        if (!(mode === 'panel' && section === 'history')) unseen++;
      }
      P().addHistory(entry).then(() => render());
    },

    setLlmStatus(status) {
      lastLlmStatus = status;
      render();
    },
    getLlmStatus: () => lastLlmStatus,

    isOpen: () => mode !== 'collapsed',
    toggle: (open) => { mode = open === false ? 'collapsed' : (mode === 'collapsed' ? 'icons' : 'collapsed'); render(); }
  };

  globalThis.AIDLP_PANEL = api;
})();
