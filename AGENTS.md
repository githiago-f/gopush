# Repository guidance

## Structure

- `internals/app/http/router`: Fiber API routes and request authentication.
- `internals/app/model/topic`: SQLite repository and topic/device/notification models.
- `internals/infra/gopush_client`: signed HTTP and SSE client used by the CLI.
- `internals/infra/webpush`: Web Push sender (VAPID keys, push-service allow-list, pruning of gone subscriptions).
- `cmd/web/public`: `sw.js` (decrypts pushes, shows notifications), `manifest.webmanifest`, icons.
- `cmd/cli`: topic, invite, publish, and SSE listen commands.
- `cmd/web`: TanStack Router/Query React client.
- `migrations`: ordered golang-migrate SQLite migrations.
- `docs/gopush.openapi.yml`: API contract; keep it aligned with routes and response bodies.

## Invariants

- Notifications are published to a topic and consumed from that topic's SSE endpoint. Do not introduce device-addressed delivery.
- SSE `id` is the topic-local, increasing notification sequence. Reconnect with `Last-Event-ID`; persist one cursor per topic in clients.
- Store only ciphertext in `topic_notifications`. Encryption and decryption happen in clients.
- Threads (`thread`, `alert` in the plaintext, README "Messages") exist only in clients: never send them to the server. `parseMessage` in `sw.js` and `main.tsx` must agree, and so must the unread records.
- Web Push payloads carry only the stored ciphertext (plus topic and sequence); never plaintext. Push endpoints must stay restricted to known push services (SSRF), and redirects are not followed.
- The web client is same-origin with the API: no CORS, strict CSP (no inline scripts/styles, no third-party hosts).
- Topic membership requires an active device. Invites expire, are single use, and must be consumed atomically with device registration.
- Signed requests cover the exact method, path, timestamp, nonce, and request body. Authenticated request nonces are single use.
- SQLite foreign keys must be enabled on every connection. Keep migration up/down scripts paired and test upgrades from the prior schema.

## Validation commands

```sh
gofmt -w <changed-go-files>
go test ./...
go build ./...
cd cmd/web && npm run build
```

When API behavior changes, update the OpenAPI file and run `lazyapi validate spec docs/gopush.openapi.yml` if the LazyAPI CLI is available.

The stateful API scenario lives at `.lazyapi/flows/topic-notification-sse.js`. Run it only against an isolated local/test database:

```sh
lazyapi run docs/gopush.openapi.yml --flow .lazyapi/flows/topic-notification-sse.js --server http://127.0.0.1:8080/api --no-contract
```
