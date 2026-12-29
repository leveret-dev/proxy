# Encrypt a Leveret server URL locally

Use this guide if you prefer the terminal to
[guided browser setup](https://proxy.leveret-dev.io/setup). Both produce the same
configuration for the official [`leveret-dev`](https://github.com/apps/leveret-dev) GitHub
App. This guide does not deploy or configure a proxy.

Encryption happens locally on your machine using the hosted proxy's public key. Anyone
reading your repository sees only the encrypted value; the hosted proxy decrypts it in
memory when forwarding a webhook.

## Requirements

- macOS or Linux
- Git
- Node.js 22 or newer

## Generate the `relay` configuration

Clone the repository, install its locked dependencies, and run the CLI:

```sh
git clone https://github.com/leveret-dev/proxy.git leveret-proxy-cli
cd leveret-proxy-cli
npm ci
node bin/leveret-seal.js
```

When prompted, enter the public HTTPS base URL that reaches your Leveret server (for
example, `https://leveret.example.ts.net` — without a `/hook` path). Entering it at the
prompt keeps the URL out of your shell history. *(For scripts, you can also pipe the URL
on standard input.)*

The command fetches the current public keyset from
`https://proxy.leveret-dev.io/.well-known/leveret-keys.json`, checks that the URL is a
public HTTPS endpoint (private and Tailscale IP addresses are rejected; public Tailscale
Funnel hostnames work), encrypts it locally, and prints:

```yaml
relay:
  endpoint_jwe: "eyJ...compact-jwe"
```

Copy that `relay` section into `.leveret.yml` at the root of the repository you want
reviewed (preserving any existing settings) and commit it to the default branch. If you
haven't already, configure and start your Leveret server using the
[official GitHub App (zero-knowledge proxy) guide](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#official-github-app-zero-knowledge-proxy).

## Optional: use a saved public keyset

By default, the CLI fetches the hosted proxy's current public keys automatically. To run
offline, save a trusted copy of the public keyset (also committed in
[`public/setup/keys.js`](../public/setup/keys.js)) and pass `--keyset`:

```sh
node bin/leveret-seal.js --keyset /path/to/leveret-keys.json
```

Current published key IDs and thumbprints:

| Key ID | Purpose | Thumbprint |
| --- | --- | --- |
| `enc-2026-08-23` | Endpoint encryption (`RSA-OAEP-256`) | `MLYj66lk4ZJjzTKdOMAXC1pVsrX0DSEYrEfRHAcSLqg` |
| `sig-2026-08-23` | Delivery signing (`Ed25519`) | `t5clp-8-Py2EUy1_yYxeEh5sgPWTULXAZ7dUQjMO7js` |
