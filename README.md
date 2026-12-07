# securetext.io

End-to-end encrypted text sharing — no accounts, no storage, no history.

A relay server hosted by [Zyno Consulting](https://zyno.io) connects the sender's and receiver's browsers. The relay forwards public keys, ciphertext and authentication tags. The shared secret, plaintext and private keys stay in the browsers.

## How it works

1. The sender's browser creates a link with a 256-bit random secret in its URL fragment. The browser sends the relay only the session identifier.
2. The receiver generates a fresh X-Wing key pair and authenticates the public key and protocol version with HMAC-SHA-256 using the link secret. The sender verifies the tag before trusting the key. Both browsers also display three numbers derived from the public key for optional comparison.
3. The sender encapsulates to the receiver's public key using X-Wing, which combines X25519 with FIPS 203 ML-KEM-768. HKDF-SHA-256 derives an AES-256-GCM key from the resulting secret. The sender encrypts the text and authenticates the encapsulation, nonce and ciphertext with the link secret.
4. The receiver verifies the tag, decapsulates the shared key material, and decrypts the text. The session uses possession of the link secret to authenticate peers.

## Link and rollout compatibility

New links use `#v2.SESSION.SECRET` and require the hybrid suite. Hybrid messages carry `v: 2` and their HMACs use a separate version domain. Refresh both browsers and create a fresh link if a cached client cannot read the new version.

Updated receivers continue to open existing `#SESSION.SECRET` links from an already-open legacy sender using RSA-OAEP-2048, AES-128-GCM and the original HMAC format. A v2 session rejects legacy messages without retrying. The WebSocket relay continues to forward opaque messages. The updated relay's message limit accounts for the larger encapsulation and preserves the previous text capacity. Existing sessions expire after five minutes of inactivity.

| Data | Visible to relay? |
|---|---|
| Session ID and IP addresses | Yes |
| Receiver public key, encapsulation and nonce | Yes |
| HMAC tags and encrypted text | Yes |
| Link secret, private keys, AES key and plaintext | No |

## Tech stack

- **Server:** Node.js, Fastify, WebSocket (`ws`)
- **Client:** Alpine.js, Web Crypto API and Noble Post-Quantum, bundled with esbuild
- **Language:** TypeScript (server + client)
- **Package manager:** Yarn Berry

## Development

```bash
yarn install
yarn dev          # build client + start dev server with hot reload
yarn test         # run tests
yarn typecheck    # type-check server and client
yarn build        # compile server + bundle/minify client
yarn start        # run compiled server
```

Requires Node.js 22+ and Corepack enabled (`corepack enable`).

## Docker

```bash
docker compose up --build
```

Or manually:

```bash
docker build -t securetext .
docker run -p 3000:3000 securetext
```

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT`   | `3000`  | Server listen port |
| `TRUST_PROXY` | unset | When set to `true`, `1`, `yes`, or `on`, rate limiting uses the last IP in `X-Forwarded-For` |
| `WS_ALLOWED_ORIGINS` | unset | Comma-separated allowlist of browser `Origin` values accepted on `/ws` |
