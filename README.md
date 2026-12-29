# Leveret Proxy

Use the official [Leveret GitHub App](https://github.com/apps/leveret-dev) without
registering or maintaining your own.

[Leveret](https://leveret-dev.io) reviews pull requests on your own machine, using the AI
tools you already have. This repository is the open-source proxy at `proxy.leveret-dev.io`
that connects GitHub to your Leveret server. Your server checks out the repository, runs
the review, and posts results directly to GitHub as `leveret-dev[bot]`.

> **Early public availability.** The official App already uses `proxy.leveret-dev.io`.
> Just want reviews? You don't need to deploy anything from this repository.

## Use the hosted proxy

1. **Make your Leveret server reachable over HTTPS.** Expose port `8090` over HTTPS using
   a reverse proxy, Cloudflare Tunnel, or Tailscale Funnel — see
   [Getting started](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#getting-started).
   smee.io won't work here: it relays only POST requests, and the proxy's readiness check
   is a GET.
2. **Encrypt your server URL.** Use the base HTTPS URL that reaches your Leveret server
   (for example `https://leveret.example.ts.net`, with no `/hook` path):
   - in your browser at
     [`https://proxy.leveret-dev.io/setup`](https://proxy.leveret-dev.io/setup) (runs
     locally in your browser; your URL is never sent anywhere), or
   - from your terminal with the [local command-line guide](docs/manual-setup.md).

   Both encrypt your URL locally and produce a `relay` block you can safely commit even in
   a public repository:

   ```yaml
   relay:
     endpoint_jwe: "eyJ...compact-jwe"
   ```

3. **Commit `.leveret.yml` to the default branch.** Add that `relay` section to
   `.leveret.yml` at the root of the repository you want reviewed (keeping any existing
   settings).
4. **Start Leveret in proxy mode, install the App, and open a pull request.** Configure
   and start your server following the
   [official GitHub App (zero-knowledge proxy) guide](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#official-github-app-zero-knowledge-proxy),
   install [`leveret-dev`](https://github.com/apps/leveret-dev) on your repositories, and
   open a pull request to see your first review.

## How it works

```mermaid
flowchart LR
    GH["📄 GitHub PR /<br>comment / reply"]:::gh
    RELAY["🔀 Official leveret-dev App +<br>proxy.leveret-dev.io<br>(no repo clones · no AI keys)"]:::tun
    TUN["🌐 HTTPS endpoint<br>(reverse proxy / Cloudflare / Tailscale)"]:::tun
    subgraph box["🏠 Your machine"]
        direction TB
        APP["⚙️ leveret-app<br>verifies signature +<br>LEVERET_SERVES"]:::core
        RUN["📦 Isolated containers<br>Serena LSP + AI harness"]:::agent
        APP --> RUN
    end
    LLM["🧠 Your AI provider"]:::store
    GH -- "webhook" --> RELAY
    RELAY -- "signed delivery +<br>scoped token" --> TUN --> APP
    RUN -- "prompts + excerpts" --> LLM
    APP -. "clone & post as<br>leveret-dev[bot]" .-> GH

    classDef gh fill:#6ea8fe,stroke:#3d6fd9,color:#111
    classDef tun fill:#ffc86b,stroke:#cc8f22,color:#111
    classDef core fill:#7ed6a2,stroke:#3d9e6a,color:#111
    classDef agent fill:#c9a0f5,stroke:#9059d1,color:#111
    classDef store fill:#9fd8e3,stroke:#4d9aab,color:#111
```

When GitHub sends a pull request or comment event:

1. The proxy verifies the webhook came from GitHub and reads `.leveret.yml` from the
   repository's default branch.
2. It decrypts your server URL in memory and checks that your Leveret server is up and
   accepting deliveries for that repository.
3. It signs the delivery and forwards the event with a short-lived token limited to that
   single repository.
4. Your Leveret server verifies the signature and its `LEVERET_SERVES` allowlist, runs the
   review locally, and posts directly to GitHub as `leveret-dev[bot]`.

## What the proxy can see

- **Reviews run on your machine.** The proxy never clones your repository, fetches pull
  request diffs, or holds AI credentials. GitHub webhook events pass through in memory,
  and `.leveret.yml` is read to check whether reviews are enabled and to find your
  encrypted server URL.
- **Your server URL stays private.** Encryption happens locally before you commit
  `.leveret.yml`, so anyone reading a public repository sees only the encrypted string.
  The hosted proxy decrypts it only in memory when forwarding an event.
- **Your server has the final say.** Every delivery is signed, and your Leveret server
  enforces its own `LEVERET_SERVES` allowlist before accepting anything.
- **The proxy doesn't store webhook payloads.** There is no database, user account system,
  dashboard, or retry queue — only minimal operational logging (never request bodies,
  tokens, endpoints, or secrets).

## Troubleshooting and opting out

- **Setup notices:** If setup is incomplete (for example, missing `.leveret.yml`, an
  unreadable URL, an unreachable server, or a server that rejects the delivery), the proxy
  leaves one comment on a newly opened or reopened pull request explaining what to fix.
  The comment never includes your server URL.
- **Opting a repository out:** Installed the App on a whole organization? Repositories
  without `.leveret.yml` will receive setup notices on new pull requests. To keep a
  repository completely silent, add this to `.leveret.yml` on its default branch:

  ```yaml
  review:
    enabled: false
  ```

## Technical & operator details

<details>
<summary>Protocol, endpoints, and running your own proxy</summary>

### Endpoints

| Route | Purpose |
| --- | --- |
| `POST /hook` | Receives GitHub webhooks (25 MB cap, HMAC-SHA256 verified), challenges `/.well-known/leveret`, and forwards signed deliveries with a repo-scoped token (`contents:read`, `pull_requests:write`, plus `issues:write` for `issue_comment`) |
| `GET /setup` | Static browser endpoint encryptor (`Cache-Control: no-store`, CSP `connect-src 'none'; form-action 'none'; frame-ancestors 'none'`) |
| `GET /.well-known/leveret-keys.json` | Published public encryption (`RSA-OAEP-256`) and signing (`Ed25519`) keys (`public, max-age=300` with SHA-256 `ETag`) |
| `GET /version` | Deployed `BUILD_COMMIT` and `BUNDLE_HASH` (`no-store`) |

The proxy rejects non-HTTPS URLs, URLs with credentials/query/fragments, and private,
loopback, link-local, or Tailscale/CGNAT IP addresses (public Tailscale Funnel hostnames
such as `*.ts.net` are allowed).

### Running your own proxy

Most teams wanting no external relay should
[create their own self-hosted GitHub App directly in Leveret](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#create-your-own-github-app-self-hosted)
rather than deploying this Worker.

Only deploy this Worker if you want to operate your own shared GitHub App relay:

1. Update the custom domain route in [`wrangler.jsonc`](wrangler.jsonc) (and hosted
   `proxy.leveret-dev.io` references in [`src/index.js`](src/index.js) and
   [`bin/leveret-seal.js`](bin/leveret-seal.js)).
2. Replace [`public/setup/keys.js`](public/setup/keys.js) with the public halves of your
   own encryption and signing keyrings so repositories encrypt against your keys.
3. Configure secrets, test, and deploy:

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

4. Point your GitHub App's webhook URL at `https://YOUR-WORKER/hook` with the same
   `WEBHOOK_SECRET`, inject `BUILD_COMMIT` and `BUNDLE_HASH` in CI for `/version`, and
   apply a Cloudflare WAF rule on `/hook` using GitHub's webhook CIDRs (keep `/version`
   and `/.well-known/leveret-keys.json` public; IP filtering is quota protection, not
   authentication).
5. On each receiving Leveret server, configure `LEVERET_RELAY_SIGNING_KEYS`,
   `LEVERET_RELAY_BOT_LOGIN` (if your App isn't `leveret-dev[bot]`), and `LEVERET_SERVES`.

</details>

## Development

Requires Node.js 22+.

```sh
npm install
npm test        # run the node:test suite
npm run check   # dry-run Cloudflare Worker bundle check
```

## Related links

- **[Leveret](https://github.com/leveret-dev/leveret)** — self-hosted code review engine
  and runner
- **[leveret-dev.io](https://leveret-dev.io)** — project overview and quick start
- **[Official GitHub App guide](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#official-github-app-zero-knowledge-proxy)** —
  full proxy mode walkthrough
- **[Leveret documentation](https://github.com/leveret-dev/leveret/blob/main/docs/README.md)** —
  deployment modes, `.leveret.yml`, `config.yml`, and operations

## License

[AGPL-3.0-or-later](LICENSE).
