# Encrypt a Leveret endpoint locally

This is the command-line alternative to the browser generator at
`https://proxy.leveret-dev.io/setup`. It creates `.leveret.yml` for the shared
Leveret GitHub App. It does not deploy or configure a proxy.

The endpoint is encrypted on your machine with the hosted proxy's public key. The
plaintext endpoint is not sent to Leveret.

## Requirements

- a POSIX-style system
- Git
- Node.js 22 or newer

## Generate `.leveret.yml`

Clone the generator and install its locked dependencies:

```sh
git clone https://github.com/leveret-dev/proxy.git leveret-proxy-cli
cd leveret-proxy-cli
npm ci
```

Read the endpoint from the terminal and generate the configuration. Reading from
standard input keeps the endpoint out of shell history:

```sh
read -r -p "Public Leveret server URL: " LEVERET_BOX_URL
printf '%s\n' "$LEVERET_BOX_URL" | node bin/leveret-seal.js > .leveret.yml
unset LEVERET_BOX_URL
```

The command fetches the current public keyset from
`https://proxy.leveret-dev.io/.well-known/leveret-keys.json`, validates the HTTPS
endpoint, encrypts it locally, and writes only:

```yaml
relay:
  endpoint_jwe: "eyJ...compact-jwe"
```

Move `.leveret.yml` to the repository that the box will serve and commit it to the
default branch. Configure the receiving box separately using the
[shared App relay instructions](https://github.com/leveret-dev/leveret/blob/main/docs/app.md#shared-leveret-app-relay).

## Verify the public keys

Current published fingerprints:

```text
enc-2026-08-23  MLYj66lk4ZJjzTKdOMAXC1pVsrX0DSEYrEfRHAcSLqg
sig-2026-08-23  t5clp-8-Py2EUy1_yYxeEh5sgPWTULXAZ7dUQjMO7js
```

For an offline or independently pinned run, save a reviewed keyset and pass
`--keyset /path/to/leveret-keys.json`.
