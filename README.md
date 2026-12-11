# GoPush

GoPush is an end-to-end encrypted notification relay. Publishers send notifications **to topics**; authorized devices consume a topic's notification stream with Server-Sent Events (SSE). The server stores ciphertext and event sequence numbers, not notification plaintext.

## How it works

1. A client creates a topic. The creating Ed25519 key is registered as its first device.
2. An active topic device creates a short-lived, single-use invite.
3. The joining device redeems the invite with its own public key.
4. A publisher encrypts a notification locally and posts it to the topic.
5. Devices read the topic's SSE stream. They send `Last-Event-ID` when reconnecting, so the server resumes after that topic sequence. Clients persist the cursor locally.

The invite authorizes device membership. The topic's AES-256-GCM key is shared separately with the invitee through a trusted channel; it is never sent in the registration request. Every authenticated write and SSE connection is signed with Ed25519 and a timestamp plus a one-use nonce.

## Requirements

- Go 1.27 or later
- Node.js and npm for the web client
- SQLite

## Start the server

Configure `.conf` (or copy `example.conf`) with a database path and `file://migrations`, then run migrations and start the API:

```sh
go run ./cmd/up
go run ./cmd/server
```

The API listens on port `8080` by default. The OpenAPI contract is in [`docs/gopush.openapi.yml`](docs/gopush.openapi.yml).

## Docker

```sh
docker build -t gopush .
docker run -p 8080:8080 -v gopush-data:/data gopush
```

The image runs migrations on start, stores the database in `/data/gopush.db`, and serves the web client at `/` (same origin as `/api`; set `web_dir` in `.conf` to do the same outside Docker). The home-lab stack in `dev-environment-setup` builds this image from `~/projects/gopush` and publishes it at `https://push.lab.home.arpa`.

## CLI

```sh
go run ./cmd/cli create team-alerts
go run ./cmd/cli invite team-alerts
go run ./cmd/cli join team-alerts --code INVITE_CODE --key TOPIC_KEY
go run ./cmd/cli notify team-alerts 'build finished'
go run ./cmd/cli listen team-alerts
```

`send` aliases `notify`; `inbox` aliases `listen`. The listener stays connected to SSE, saves its last topic sequence, and resumes there after reconnect or restart. State and keys are stored under `~/.gopush` with file permissions `0600`. Set `--server` or `--keys-path` to override defaults.

## Web client

```sh
cd cmd/web
npm install
npm run dev
```

Vite proxies `/api` to `http://localhost:8080`. The client can also connect to another API URL. It publishes notifications to the selected topic and reads only events after the saved per-topic SSE cursor.

## API signing

Authenticated requests send `X-Device-ID`, `X-Signature`, `X-Signature-Timestamp` (Unix seconds), and `X-Signature-Nonce`. The signature is Ed25519 over the UTF-8 bytes of `METHOD\nPATH\nTIMESTAMP\nNONCE\nBODY`, where `BODY` is the exact JSON body (empty for SSE GET). The server accepts timestamps within five minutes and rejects nonce reuse.

## Tests and builds

```sh
go test ./...
go build ./...
cd cmd/web && npm run build
```

The Go tests exercise migration upgrades, invite consumption, topic notification cursors, signatures, and SSE resume behavior.

## Current security boundaries

The relay sees topic IDs, device public keys, timestamps, notification sizes, and delivery timing. It does not decrypt notification bodies. The web client currently stores private and topic keys in browser local storage. The shared topic key is not automatically rotated when a device is revoked, so revocation cannot erase that device's prior or future access to notifications encrypted with the existing key.
