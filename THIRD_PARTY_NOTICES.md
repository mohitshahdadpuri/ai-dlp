# Third-Party Notices

This repository incorporates rules, ideas, and model attributions from the following open-source projects.

---

## 1. Betterleaks (`betterleaks/betterleaks`) — MIT License

Curated, prefix-anchored, offline secret-detection rules in `aidlp-sanitizer/patterns.json` were adapted from `config/betterleaks.toml` in [`betterleaks/betterleaks`](https://github.com/betterleaks/betterleaks) at release **`v2.0.3`** (commit `bc75d2b1c15aa90276023ec7fd4c61ef5853af76`).

### What was included / excluded

- **Included (adapted for Rust `regex`, offline-only, with opt-in `minEntropy` calibration):**
  - `zoho-oauth-token.1`, `zoho-zapi-key.1`, `postman-api-token`
  - `supabase-management-token`, `supabase-project-api-key`
  - `vercel-personal-access-token`, `vercel-ai-gateway-key`, `vercel-app-access-token`, `vercel-integration-token`, `vercel-app-refresh-token`
  - `cloudflare-api-key.2`, `cloudflare-origin-ca-key`
  - `linear-api-key`, `notion-api-token`, `replicate-api-token`
  - `groq-api-key`, `openrouter-api-key`, `perplexity-api-key`, `togetherai-api-key`, `xai-api-key`, `pinecone-api-key.2`
  - `langchain-langsmith-personal-access-token`, `langchain-langsmith-service-key`
  - `gcp-gemini-api`, `anthropic-oauth-access-token`, `anthropic-oauth-refresh-token`
  - `aws-amazon-bedrock-api-key-long-lived`, `aws-access-token` (`A3T[A-Z0-9]` prefix extension), `stripe-access-token` (`prod` prefix extension)
  - `azure-ad-client-secret`, `resend-api-key.1`, `sendinblue-api-token`
  - `doppler-api-token`, `digitalocean-pat`, `digitalocean-access-token`, `digitalocean-refresh-token`
  - `pypi-upload-token`, `rubygems-api-token`, `nuget-api-key`
  - `sentry-user-token`, `sentry-org-token`
  - `planetscale-api-token`, `planetscale-oauth-token`, `planetscale-password`
  - `render-api-key`, `neon-api-key`, `posthog-personal-api-key`, `figma-personal-access-token`
  - `airtable-personnal-access-token`, `databricks-api-token`
  - `dockerhub-personal-access-token`, `dockerhub-organization-access-token`
  - `grafana-cloud-api-token`, `grafana-service-account-token`
  - `hashicorp-tf-api-token`, `pulumi-api-token`
  - `shopify-access-token`, `shopify-custom-access-token`, `shopify-private-app-access-token`, `shopify-shared-secret`
  - `tailscale-api-key.1`, `tailscale-auth-key`, `tailscale-oauth-client-secret`, `tailscale-webhook-secret`, `tailscale-scim-key`
  - `atlassian-api-token`, `buildkite-user-access-token`, `circleci-personal-token`
  - `dynatrace-api-token`, `elastic-cloud-api-key`, `heroku-api-key-v2`
  - `artifactory-api-key`, `artifactory-reference-token`, `discord-webhook-url`
  - `gitlab-pat-routable`, `gitlab-pat-routable-versioned`, `gitlab-deploy-token`, `gitlab-runner-authentication-token`, `gitlab-runner-authentication-token-routable`
  - `slack-app-token`, `slack-session-token`, `slack-config-access-token`, `slack-config-refresh-token`
  - `mapbox-secret-token`
- **Explicitly excluded:**
  - `internal/words/` (`words.txt.gz` — `wordfreq` subset, `CC-BY-SA-4.0`)
  - All live HTTP validators (`validate = http.get(...)`)
  - Generic / keyword+hex rules (e.g., Datadog/Twilio keyword + 32–40 hex)
  - Any rule relying on stopword allowlists

### License Text (verbatim)

```text
MIT License

Copyright (c) 2026 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. Baseline NER Model Stack (referenced, not committed to git)

### `urchade/gliner_multi_pii-v1` (ONNX community export: `onnx-community/gliner_multi_pii-v1`) — Apache-2.0

- Upstream repository: <https://huggingface.co/urchade/gliner_multi_pii-v1>
- License: [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)
- Copyright: Urchade Zaratiana and contributors (GLiNER authors)
- Used at runtime as an optional local on-device PII detector (`aidlp-sanitizer/models/gliner/`, excluded from git).

### `microsoft/mdeberta-v3-base` — MIT License

- Upstream repository: <https://huggingface.co/microsoft/mdeberta-v3-base>
- Backbone architecture for `urchade/gliner_multi_pii-v1`.
- License: MIT License, Copyright (c) Microsoft Corporation.
