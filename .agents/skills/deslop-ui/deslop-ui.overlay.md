# deslop-ui overlay: AI DLP (ai-dlp)

On-device DLP for AI chat. UI surfaces:
- Browser extension: `ai-dlp-capture/popup.html`, the in-page panel, and options.
- Admin policy console: `ai-dlp-server/public/admin/` (plain JS, hash router, self-hosted Inter and JetBrains Mono fonts).

## Security warnings come first
- Risk and block states must stand out. Warning colors, badges, and icons on detections, blocks, and policy violations are meaningful, not decoration. Never hide or soften them for minimalism.
- Keep the reason a prompt or file was blocked visible. Don't move it into a tooltip.

## Platform constraints
- Console CSP is `script-src 'self'; style-src 'self'`. No inline scripts or styles, and no external fonts, scripts, or images.
- Build DOM safely. No `innerHTML` with untrusted content.
- The console router uses hash routes. Put console tabs and filters in the hash query (`#/route?...`) so views survive a refresh.
- Extension pages follow the extension's own CSP. No remote code or assets.

## Layout
- The extension popup is small: keep the primary action and current status above the fold, and avoid nested scrolling.
- The console is an admin tool: dense tables are fine, but drop counts and timestamps the admin can't act on.

## Copy
- Plain, literal security wording. One crisp line at most for hints. Never repeat a heading or status.

## Verification
- Check the popup, panel, and console, in light and dark if the surface supports both.
- Check allowed, warned, blocked, empty, loading, and error states.
- Run the repo's unit and console E2E tests, and attach screenshots of changed screens.
