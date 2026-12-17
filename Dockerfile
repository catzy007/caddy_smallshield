FROM caddy:2-builder AS builder
WORKDIR /src
COPY . .
RUN xcaddy build \
    --with github.com/catzy007/caddy_smallshield=.

FROM caddy:2-alpine
RUN apk add --no-cache tzdata nss-tools
COPY --from=builder /src/caddy /usr/bin/caddy
