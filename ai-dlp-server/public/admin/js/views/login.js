// Sign-in screen. Rendered without the sidebar. The server answers with an
// HttpOnly session cookie; nothing secret is kept in the page.
import { api } from '../api.js';
import { html, mount, logo, icon, $ } from '../ui.js';

export const title = 'Sign in';
export const bare = true; // full-page, no app shell

export function messageFor(err) {
  if (!err) return '';
  if (err.status === 401) return 'Incorrect username or password.';
  if (err.status === 429) return err.message || 'Too many sign-in attempts. Wait a few minutes and try again.';
  if (err.status === 503) return 'Sign-in is not configured on this server. Set AIDLP_ADMIN_USER, AIDLP_ADMIN_PASS and AIDLP_SESSION_SECRET.';
  if (err.status === 403) return 'This sign-in request was refused. Open the console from its own address and try again.';
  if (err.status === 0) return err.message;
  return err.message || 'Sign-in failed. Try again.';
}

export async function render(root, ctx) {
  const { route, auth, onSignedIn } = ctx;
  const expired = route.query.reason === 'expired';
  mount(root, html`
    <div class="login-card card">
      <div class="login-brand">${logo(36)}<div><div class="login-brand-name">AI DLP</div><div class="login-brand-sub">Admin console</div></div></div>
      <div class="stack">
        <h1 id="login-title">Sign in</h1>
        <p class="sub">Use the admin account configured on this policy server.</p>
      </div>
      ${auth.configured === false ? html`<div class="banner warn" data-unconfigured>Sign-in is not configured on this server yet. An operator must set <code>AIDLP_ADMIN_USER</code>, <code>AIDLP_ADMIN_PASS</code> and <code>AIDLP_SESSION_SECRET</code>.</div>` : ''}
      ${expired ? html`<div class="banner info" role="status">Your session ended. Sign in again to continue.</div>` : ''}
      <div class="login-error" id="login-error" data-error aria-live="assertive" aria-atomic="true"></div>
      <form class="stack-lg" data-login novalidate aria-labelledby="login-title">
        <div class="field">
          <label class="label" for="login-user">Username</label>
          <input class="input" id="login-user" name="username" type="text" autocomplete="username"
            autocapitalize="none" spellcheck="false" required aria-required="true">
        </div>
        <div class="field">
          <label class="label" for="login-pass">Password</label>
          <div class="pw-wrap">
            <input class="input" id="login-pass" name="password" type="password" autocomplete="current-password"
              required aria-required="true">
            <button type="button" class="pw-toggle" data-toggle aria-controls="login-pass" aria-pressed="false">Show<span class="sr-only"> password</span></button>
          </div>
        </div>
        <button type="submit" class="btn primary block" data-submit>Sign in</button>
      </form>
      <p class="login-foot">${icon.lock(14)}<span>Sessions last up to 12 hours and end when you sign out.</span></p>
    </div>`);

  const form = $('[data-login]', root);
  const user = $('#login-user', root);
  const pass = $('#login-pass', root);
  const errBox = $('[data-error]', root);
  const submit = $('[data-submit]', root);
  const toggle = $('[data-toggle]', root);

  const setError = (msg, field) => {
    errBox.textContent = msg || '';
    for (const el of [user, pass]) {
      el.removeAttribute('aria-invalid');
      el.removeAttribute('aria-describedby');
    }
    if (msg && field) {
      for (const el of Array.isArray(field) ? field : [field]) {
        el.setAttribute('aria-invalid', 'true');
        el.setAttribute('aria-describedby', 'login-error');
      }
    }
  };

  toggle.addEventListener('click', () => {
    const show = pass.type === 'password';
    pass.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.firstChild.textContent = show ? 'Hide' : 'Show';
    pass.focus();
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const u = user.value.trim();
    const p = pass.value;
    if (!u || !p) {
      const missing = [!u && user, !p && pass].filter(Boolean);
      setError(!u && !p ? 'Enter your username and password.' : !u ? 'Enter your username.' : 'Enter your password.', missing);
      missing[0].focus();
      return;
    }
    setError('');
    submit.disabled = true;
    submit.setAttribute('aria-busy', 'true');
    submit.textContent = 'Signing in…';
    try {
      const r = await api.login(u, p);
      pass.value = '';
      await onSignedIn(r.user || u);
    } catch (err) {
      setError(messageFor(err), err.status === 401 ? [user, pass] : null);
      submit.disabled = false;
      submit.removeAttribute('aria-busy');
      submit.textContent = 'Sign in';
      if (err.status === 401) { pass.value = ''; pass.focus(); } else { submit.focus(); }
    }
  });

  // Focus management: start in the first empty field.
  (user.value ? pass : user).focus();
}
