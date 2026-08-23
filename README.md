# Leveret App proxy

Initial Cloudflare Worker relay for the shared Leveret GitHub App.

## What it does

`POST /hook`:

1. caps the body at GitHub's 25 MB webhook limit and verifies
   `X-Hub-Signature-256` against the untouched bytes;
2. mints an installation token narrowed to the delivery repository and
   `contents:read` / `pull_requests:write`;
3. reads `relay.endpoint_jwe` from `.leveret.yml` on that repository's default
   branch and decrypts it only in memory;
4. rejects non-HTTPS, local, private, link-local, and tailnet destinations;
5. challenges `GET {endpoint}/.well-known/leveret?repo=...&iid=...`;
6. signs the raw body and fixed relay metadata with the current Ed25519 key;
7. forwards the body, signature headers, and repository-scoped installation token.

No request body or token is logged. `GET /version` reports the injected build
commit and bundle hash.

## Deploy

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

Set the GitHub App webhook URL to `https://YOUR-WORKER/hook` and use the same
webhook secret. Inject `BUILD_COMMIT` and `BUNDLE_HASH` as non-secret Worker values
in the deployment pipeline for useful `/version` output.

Each repository uses the guided generator at
`https://proxy.leveret-dev.io/setup` or the manual procedure below. Both produce:

```yaml
relay:
  endpoint_jwe: "eyJ...compact-jwe"
```

The box must answer the challenge only when it serves the supplied repository and
installation, then accept the forwarded webhook and installation token. Its own
`serves:` allowlist remains the final destination-side authority.

Apply a Cloudflare WAF rule to `/hook` using GitHub's current webhook CIDRs before
production deployment. Keep `/version` public. IP filtering is quota protection,
not authentication; HMAC verification remains mandatory.

## Deliberately absent

No database, accounts, dashboard, endpoint cache, retry queue, replay dedupe,
return channel, pull mode, arbitrary forwarded headers, or request-body logging.
Add each only when its concrete
trigger in [Leveret issue #34](https://github.com/leveret-dev/leveret/issues/34)
occurs.

## Manual setup

On a POSIX-style system with Node.js installed, clone this repository and install
the locked dependencies:

```sh
git clone https://github.com/leveret-dev/proxy.git
cd proxy
npm ci
```

Run the generator. The endpoint is read from standard input so it need not appear
in shell history:

```sh
read -r -p "Public Leveret box URL: " LEVERET_BOX_URL
printf '%s\n' "$LEVERET_BOX_URL" | node bin/leveret-seal.js > .leveret.yml
unset LEVERET_BOX_URL
```

The command fetches the current keyset from
`https://proxy.leveret-dev.io/.well-known/leveret-keys.json`, validates the public
HTTPS endpoint, encrypts locally, and writes only `relay.endpoint_jwe`.

Current published key fingerprints:

```text
enc-2026-08-23  MLYj66lk4ZJjzTKdOMAXC1pVsrX0DSEYrEfRHAcSLqg
sig-2026-08-23  t5clp-8-Py2EUy1_yYxeEh5sgPWTULXAZ7dUQjMO7js
```

For an offline or independently pinned run, save a reviewed keyset and pass
`--keyset /path/to/leveret-keys.json`.
