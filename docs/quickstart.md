# GoPush quickstart

## Server

Set the SQLite path and migration directory in `.conf`, then run:

```sh
go run ./cmd/up
go run ./cmd/server
```

## CLI

```sh
go run ./cmd/cli create team-alerts
go run ./cmd/cli invite team-alerts
go run ./cmd/cli join team-alerts --code CODE --key TOPIC_KEY
go run ./cmd/cli notify team-alerts 'build finished'
go run ./cmd/cli listen team-alerts
```

The invite output includes the topic key. Share the code and key with the joining device over a trusted channel. The service receives only the short-lived code hash and encrypted notification bodies. `listen` consumes the topic's SSE stream and resumes from the last saved event ID.

## Web

```sh
cd cmd/web
npm install
npm run dev
```

Vite serves the UI and proxies `/api` requests to `http://localhost:8080`. The web client also accepts an API server URL in its header. For a separate web origin, the server enables CORS for the signed API headers.

Each topic uses a random AES-256-GCM key. The web client stores its private Ed25519 key, topic keys, and SSE cursors in browser local storage; the CLI stores them with mode `0600` under `~/.gopush`. Invites transfer the topic key separately from server authorization.

## Request signatures

Authenticated requests include `X-Device-ID`, `X-Signature`, `X-Signature-Timestamp` (Unix seconds), and `X-Signature-Nonce`. Ed25519 signs the UTF-8 string `METHOD\nPATH\nTIMESTAMP\nNONCE\nBODY`, where `BODY` is the exact JSON byte sequence sent. Timestamps are accepted for five minutes and each nonce can be used once.

For a local API flow test, start a migrated test server and run:

```sh
lazyapi validate spec docs/gopush.openapi.yml
lazyapi run docs/gopush.openapi.yml --flow .lazyapi/flows/topic-notification-sse.js --server http://127.0.0.1:8080/api --no-contract
```

`--no-contract` is needed because LazyAPI currently does not validate `text/event-stream` response bodies; the flow still checks operation requests, response statuses, invite acceptance, and SSE cursor behavior.
