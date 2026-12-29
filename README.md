# Leveret Proxy

**Zero-knowledge Cloudflare Worker proxy for the official [`leveret-dev`](https://github.com/apps/leveret-dev) GitHub App.**

This repository contains the open-source proxy running at `proxy.leveret-dev.io` for
[Leveret](https://github.com/leveret-dev/leveret) ([leveret-dev.io](https://leveret-dev.io)) —
a self-hosted, bring-your-own-AI code review runner. The proxy lets you use the official
`leveret-dev` GitHub App without registering or maintaining your own App, while keeping
your repository checkouts, diffs, and AI credentials on your own hardware.

> **Status:** Early public availability. The hosted proxy at `proxy.leveret-dev.io` backs
> the official [`leveret-dev`](https://github.com/apps/leveret-dev) GitHub App and is open
> source under AGPL-3.0-or-later.

## Use the hosted proxy

The official [`leveret-dev`](https://github.com/apps/leveret-dev) GitHub App already uses
`proxy.leveret-dev.io`. Repository owners do **not** need to deploy this Worker or create
proxy keys.

1. **Install** the official [`leveret-dev`](https://github.com/apps/leveret-dev) GitHub
   App on your repositories.
2. **Encrypt your Leveret server URL** locally using either:
   - the guided browser generator at
     [`https://proxy.leveret-dev.io/setup`](https://proxy.leveret-dev.io/setup) (runs
     entirely in your browser under a `connect-src 'none'` CSP — your URL is never
     submitted), or
   - the [local command-line guide](docs/manual-setup.md).

   Both encrypt your public HTTPS URL with the hosted proxy's public key and produce a
   `.leveret.yml` safe to commit to your repository's default branch, even on public
   repositories:

   ```yaml
   relay:
     endpoint_jwe: "eyJ...compact-jwe"
   ```

3. **Run your Leveret server** behind any public HTTPS endpoint (reverse proxy,
   Cloudflare Tunnel, or Tailscale Funnel) by following the
   [official GitHub App (zero-knowledge proxy) guide](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#official-github-app-zero-knowledge-proxy).

### Opting a repository out

A repository the App can reach but that should not be reviewed opts out with Leveret's own
setting in `.leveret.yml` on its default branch:

```yaml
review:
  enabled: false
```

Every delivery for that repository is then dropped with `202`, and nothing is posted.

## How it works

```mermaid
flowchart LR
    GH["📄 GitHub PR /<br>comment / reply"]:::gh
    PROXY["🔀 proxy.leveret-dev.io<br>(no code · no AI keys)"]:::tun
    TUN["🌐 HTTPS endpoint<br>(reverse proxy / Cloudflare / Tailscale)"]:::tun
    subgraph box["🏠 Your machine"]
        direction TB
        APP["⚙️ leveret-app<br>verifies Ed25519 signature +<br>LEVERET_SERVES"]:::core
        RUN["📦 Isolated containers<br>Serena LSP + AI harness"]:::agent
        APP --> RUN
    end
    LLM["🧠 Your AI provider"]:::store

    GH -- "webhook" --> PROXY
    PROXY -- "reads endpoint_jwe<br>from .leveret.yml" --> GH
    PROXY -- "signed delivery +<br>scoped repo token" --> TUN --> APP
    RUN -- "prompts + excerpts" --> LLM
    APP -. "clone & post as<br>leveret-dev[bot]" .-> GH

    classDef gh fill:#6ea8fe,stroke:#3d6fd9,color:#111
    classDef tun fill:#ffc86b,stroke:#cc8f22,color:#111
    classDef core fill:#7ed6a2,stroke:#3d9e6a,color:#111
    classDef agent fill:#c9a0f5,stroke:#9059d1,color:#111
    classDef store fill:#9fd8e3,stroke:#4d9aab,color:#111
```

On every `POST /hook` delivery from GitHub, the Worker:

1. Caps the request body at GitHub's 25 MB webhook limit and verifies
   `X-Hub-Signature-256` against the untouched bytes.
2. Mints a short-lived installation token narrowed to the single delivery repository with
   `contents:read` and `pull_requests:write`, plus `issues:write` for `issue_comment`
   deliveries (so `@leveret-dev review` can react to the requesting comment).
3. Reads `.leveret.yml` from that repository's default branch. If `review.enabled` is
   `false`, drops the delivery with `202`. Otherwise decrypts `relay.endpoint_jwe`
   (`RSA-OAEP-256` + `A256GCM`) only in memory.
4. Rejects non-HTTPS, credentialed, query/fragment, local, private, link-local, loopback,
   and tailnet/CGNAT destinations.
5. Challenges `GET {endpoint}/.well-known/leveret?repo=...&iid=...` (with redirects
   disabled) so your Leveret server confirms it serves that repository and installation.
6. Signs the fixed v1 delivery metadata and SHA-256 hashes of the raw body and sealed
   configuration with the current Ed25519 key.
7. Forwards the untouched webhook body, `X-Leveret-*` signature headers, and
   repository-scoped installation token to your Leveret server.

### Actionable pull request notices

When a pull request is opened or reopened and delivery fails for a reason maintainers can
fix (missing or invalid `.leveret.yml`, an endpoint that cannot be decrypted or is not a
public HTTPS URL, a server that fails the readiness challenge, or a server that rejects
the delivery), the proxy posts one comment (`🐇 Leveret cannot review this pull request`)
explaining what to fix. The comment never names the endpoint URL. Failures of the proxy's
own secrets are logged only.

## Privacy & security properties

- **Never sees your code, diffs, or AI keys.** The proxy relays only GitHub webhook
  payloads and a short-lived, repository-scoped installation token. Your Leveret server
  clones from GitHub and calls your AI provider directly.
- **Encrypted endpoints in public repositories.** Server URLs are asymmetrically
  encrypted (`endpoint_jwe`) on your machine or in your browser before being committed to
  `.leveret.yml`, and decrypted only in memory per delivery.
- **Zero-transmission browser setup.** `/setup` is served with `Cache-Control: no-store`
  and a strict Content Security Policy (`connect-src 'none'`, `form-action 'none'`,
  `frame-ancestors 'none'`).
- **Destination-side authority.** Your Leveret server answers `/.well-known/leveret` only
  for repositories it serves and verifies the Ed25519 signature, 5-minute timestamp
  window, body hash, configuration hash, and its own `LEVERET_SERVES` allowlist before
  accepting any delivery.
- **No sensitive logging.** Error logs record only the failing step name, delivery ID,
  repository, error name, and HTTP status — never request bodies, tokens, endpoints, or
  secrets.
- **Stateless by design (deliberately absent).** No database, accounts, dashboard,
  endpoint cache, retry queue, replay dedupe, return channel, pull mode, arbitrary
  forwarded headers, or request-body logging. Each would be added only if its concrete
  trigger in [Leveret issue #34](https://github.com/leveret-dev/leveret/issues/34) occurs.

## Endpoints

| Route | Purpose | Notes |
| --- | --- | --- |
| `POST /hook` | GitHub App webhook receiver | Verifies HMAC, challenges target server, forwards signed delivery |
| `GET /setup` | Guided browser endpoint encryptor | Static page; strict `connect-src 'none'` CSP, `no-store` |
| `GET /.well-known/leveret-keys.json` | Published public encryption & signing keys | `public, max-age=300` with SHA-256 `ETag` |
| `GET /version` | Deployed build commit & bundle hash | `no-store` JSON |

## Self-host the proxy

This section is **only** for operators deploying their own Cloudflare Worker and shared
GitHub App. It is not needed to use the official `leveret-dev` App, and if you want zero
relay for a single team or organization, you can instead
[create your own self-hosted GitHub App directly in Leveret](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#create-your-own-github-app-self-hosted)
without running a proxy at all.

```sh
npm install
npx wrangler secret put APP_ID
npx wrangler secret put APP_PRIVATE_KEY < /path/to/github-app.pem
npx wrangler secret put ENDPOINT_DECRYPTION_KEYS < /path/to/endpoint-keyring.json
npx wrangler secret put DELIVERY_SIGNING_KEYS < /path/to/delivery-keyring.json
npx wrangler secret put WEBHOOK_SECRET
npm test
npm run check
npx wrangler deploy
```

Before deploying to production:

- Set your GitHub App's webhook URL to `https://YOUR-WORKER/hook` using the same
  `WEBHOOK_SECRET`.
- Replace the committed public keyset in [`public/setup/keys.js`](public/setup/keys.js)
  with the public halves matching your own `ENDPOINT_DECRYPTION_KEYS` and
  `DELIVERY_SIGNING_KEYS`. Repositories using your deployment must encrypt against your
  keyset, not the hosted proxy's keys.
- Inject `BUILD_COMMIT` and `BUNDLE_HASH` as non-secret Worker values in your deployment
  pipeline for accurate `/version` output.
- Apply a Cloudflare WAF rule to `/hook` using GitHub's current webhook CIDRs. Keep
  `/version` and `/.well-known/leveret-keys.json` public. IP filtering is quota
  protection, not authentication; HMAC verification remains mandatory.
- Configure each receiving Leveret server with your published signing keys
  (`LEVERET_RELAY_SIGNING_KEYS`) and `LEVERET_SERVES` allowlist.

## Development

Requires Node.js 22+.

```sh
npm install
npm test        # run the node:test suite
npm run check   # dry-run Cloudflare Worker bundle check
```

## Related links

- **[Leveret](https://github.com/leveret-dev/leveret)** — core code review engine, runner,
  and operator dashboard
- **[leveret-dev.io](https://leveret-dev.io)** — project overview and quick start
- **[Leveret documentation](https://github.com/leveret-dev/leveret/blob/main/docs/README.md)** —
  deployment modes, `.leveret.yml`, `config.yml`, and operations
- **[Official `leveret-dev` GitHub App](https://github.com/apps/leveret-dev)** — install
  on your repositories

## License

[AGPL-3.0-or-later](LICENSE).
