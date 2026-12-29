# Encrypt a Leveret server URL locally

This is the command-line alternative to the guided browser generator at
[`https://proxy.leveret-dev.io/setup`](https://proxy.leveret-dev.io/setup). It creates
`.leveret.yml` for the official [`leveret-dev`](https://github.com/apps/leveret-dev)
GitHub App and hosted zero-knowledge proxy (`proxy.leveret-dev.io`). It does not deploy or configure a proxy.

Your Leveret server URL is encrypted on your machine with the hosted proxy's public key
(`RSA-OAEP-256` + `A256GCM`). The plaintext URL is never sent to Leveret, and the
resulting `.leveret.yml` is safe to commit even in public repositories.

## Requirements

- A POSIX-style shell (macOS or Linux)
- Git
- Node.js 22 or newer

## Generate `.leveret.yml`

Clone the repository and install its locked dependencies:

```sh
git clone https://github.com/leveret-dev/proxy.git leveret-proxy-cli
cd leveret-proxy-cli
npm ci
```

Read your public Leveret server URL from the terminal and generate `.leveret.yml`. Reading
via standard input keeps the URL out of your shell history (running
`node bin/leveret-seal.js` directly in an interactive terminal also prompts for it):

```sh
read -r -p "Public Leveret server URL: " LEVERET_SERVER_URL
printf '%s\n' "$LEVERET_SERVER_URL" | node bin/leveret-seal.js > .leveret.yml
unset LEVERET_SERVER_URL
```

The command fetches the current public keyset from
`https://proxy.leveret-dev.io/.well-known/leveret-keys.json`, validates that the URL is a
public HTTPS endpoint (without credentials, query parameters, fragments, or private,
local, or tailnet addresses), encrypts it locally, and writes only:

```yaml
relay:
  endpoint_jwe: "eyJ...compact-jwe"
```

Move `.leveret.yml` to the root of the repository that your Leveret server will serve and
commit it to the default branch. Then configure the receiving server using the
[official GitHub App (zero-knowledge proxy) guide](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#official-github-app-zero-knowledge-proxy).

## Verify the public keys

Current published key fingerprints (also committed in
[`public/setup/keys.js`](../public/setup/keys.js)):

| Key ID | Purpose | Thumbprint |
| --- | --- | --- |
| `enc-2026-08-23` | Endpoint encryption (`RSA-OAEP-256`) | `MLYj66lk4ZJjzTKdOMAXC1pVsrX0DSEYrEfRHAcSLqg` |
| `sig-2026-08-23` | Delivery signing (`Ed25519`) | `t5clp-8-Py2EUy1_yYxeEh5sgPWTULXAZ7dUQjMO7js` |

For an offline or independently pinned run, save a reviewed keyset JSON file and pass
`--keyset /path/to/leveret-keys.json`:

```sh
node bin/leveret-seal.js --keyset /path/to/leveret-keys.json > .leveret.yml
```
