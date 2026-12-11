# gopush server + web client in one image. Migrations run on start, then the API listens on
# :8080 and serves the web client at "/". The SQLite database lives in /data (mount a volume).
#   docker build -t gopush . && docker run -p 8080:8080 -v gopush-data:/data gopush
FROM node:lts-slim AS web
WORKDIR /web
COPY cmd/web/package.json cmd/web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY cmd/web/ ./
RUN npm run build

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# go-sqlite3 needs cgo
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/gopush-server ./cmd/server && \
    CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/gopush-up ./cmd/up

FROM debian:trixie-slim
# public CA roots: Web Push delivers over HTTPS to the browsers' push services (FCM, Apple, ...)
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /out/ /usr/local/bin/
COPY --from=web /web/dist/ /app/web/
COPY migrations/ /app/migrations/
COPY example.conf /app/.conf
# the config is read from the working directory: database in /data, web client served at /
RUN sed -i -e 's|^file_path .*|file_path       = "/data/gopush.db"|' \
           -e 's|^port .*|&\nweb_dir  = "/app/web"|' /app/.conf && \
    grep -q '^web_dir' /app/.conf && grep -q '/data/gopush.db' /app/.conf && mkdir -p /data
VOLUME /data
EXPOSE 8080
CMD ["sh", "-c", "gopush-up && exec gopush-server"]
