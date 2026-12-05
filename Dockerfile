# Build go
FROM golang:1.27.3-alpine AS builder
WORKDIR /app
RUN apk add --no-cache curl ca-certificates
COPY . .
ENV CGO_ENABLED=0
RUN GOEXPERIMENT=jsonv2 go mod download
RUN GOEXPERIMENT=jsonv2 go build -v -trimpath -ldflags "-s -w -buildid=" -o v2node .
RUN curl -fsSL "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geoip.dat" -o geoip.dat \
    && curl -fsSL "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geosite.dat" -o geosite.dat

# Release
FROM alpine
RUN apk --update --no-cache add tzdata ca-certificates \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
RUN mkdir -p /etc/v2node/
ENV XRAY_LOCATION_ASSET=/etc/v2node
COPY --from=builder /app/v2node /usr/local/bin/v2node
COPY --from=builder /app/geoip.dat /etc/v2node/geoip.dat
COPY --from=builder /app/geosite.dat /etc/v2node/geosite.dat

ENTRYPOINT ["v2node", "server", "--config", "/etc/v2node/config.json"]
