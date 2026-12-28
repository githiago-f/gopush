# GoPush

GoPush is an end-to-end encrypted notification relay. Publishers send notifications **to topics**; authorized devices consume a topic's notification stream with Server-Sent Events (SSE). The server stores ciphertext and event sequence numbers, not notification plaintext.

## How it works

1. A client creates a topic. The creating Ed25519 key is registered as its first device.
2. An active topic device creates a short-lived, single-use invite.
3. The joining device redeems the invite with its own public key.
4. A publisher encrypts a notification locally and posts it to the topic.
5. Devices read the topic's SSE stream. They send `Last-Event-ID` when reconnecting, so the server resumes after that topic sequence. Clients persist the cursor locally.
6. Browsers can also register a Web Push subscription per topic device. Each new notification is then pushed to them (not to the sender) with its ciphertext, so the phone shows it with the app closed; the service worker decrypts it with the topic key kept on the device.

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

The image runs migrations on start, stores the database in `/data/gopush.db`, and serves the web client at `/` (same origin as `/api`; set `web_dir` in `.conf` to do the same outside Docker). The Web Push (VAPID) key pair is created on first start in `/data/vapid.json` (mode 0600; `vapid_key_file` and `vapid_subject` in `.conf` override it). The container needs outbound HTTPS to the browsers' push services. The home-lab stack in `dev-environment-setup` builds this image from `~/projects/gopush` and publishes it at `https://<LAB_IP>` and `https://push.lab.home.arpa`.

## CLI

```sh
go run ./cmd/cli create team-alerts
go run ./cmd/cli invite team-alerts            # or --link: one link to open on the joining device
go run ./cmd/cli join team-alerts --code INVITE_CODE --key TOPIC_KEY
go run ./cmd/cli notify team-alerts 'build finished' [--title 'CI'] [--thread build/42] [--alert]
go run ./cmd/cli listen team-alerts
```

`send` aliases `notify`; `inbox` aliases `listen`. The listener stays connected to SSE, saves its last topic sequence, and resumes there after reconnect or restart. State and keys are stored under `~/.gopush` with file permissions `0600`. Set `--server` or `--keys-path` to override defaults.

## Web client

```sh
cd cmd/web
npm install
npm run dev
```

Vite proxies `/api` to `http://localhost:8080`. The client always talks to its own origin (the server sends no CORS headers and a strict Content-Security-Policy). It publishes notifications to the selected topic and reads only events after the saved per-topic SSE cursors.

The messages of the open topic fill the screen, newest first. The topic list is a drawer that closes when you pick a topic; creating a topic, joining by invite, publishing and inviting open in modals. Received messages (ciphertext) stay in the browser's IndexedDB until deleted. Pinned messages are marked there too, never on the server: the pin button lists them across topics, and clearing a topic keeps them.

The client receives every topic of the device and counts the unread messages of each: in the topic list, the browser tab (title and icon) and, where the platform has app badges (iPhone, desktop), the installed app's icon. With Web Push on, the service worker keeps counting while the app is closed. A topic is read when its newest messages are on screen.

It is an installable app (manifest + service worker). "Turn on notifications" subscribes the browser to Web Push and registers the subscription for every topic of the device. Invite links (`https://<server>/#join=…`, made by "Invite a device" in the topic options or `gopush invite --link`) carry the invite code and topic key in the URL fragment, which browsers never send to the server; the app removes it from the address bar on load. Web Push needs a secure context: HTTPS with a certificate the device trusts (or localhost). On iPhone, push works only after "Add to Home Screen" (iOS 16.4+).

## Messages

What clients encrypt is plain text, or JSON with a `body`:

| key | |
|---|---|
| `title` | shown above the body |
| `thread` | what the message is about, e.g. `task/T-14`. In a topic, messages with the same thread are one notification: the newest takes the place of the one before, on the lock screen and in the app (which keeps the earlier ones folded under it), and they count as one unread |
| `alert` | when it updates a thread already on screen: `true` makes a sound again, left out does not. `false` never makes one and does not count as unread |

Threads are made by the clients. The server stores every message as before and cannot see them.
Pinning, deleting and clearing apply to the whole thread.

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

The relay sees topic IDs, device public keys, timestamps, notification sizes, and delivery timing. It does not decrypt notification bodies. With Web Push, the browser's push service (Google, Apple, Mozilla, Microsoft) also sees that a device got a push, when, and its size, never the text (RFC 8291 encryption on top of the topic encryption). Push subscriptions are accepted only for those services' https endpoints, so clients cannot make the relay call other hosts. The web client stores private and topic keys in browser local storage; topic keys are mirrored to IndexedDB so the service worker can decrypt pushes. The shared topic key is not automatically rotated when a device is revoked, so revocation cannot erase that device's prior or future access to notifications encrypted with the existing key.
