FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api ./api
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/srv6-nat ./cmd/srv6-nat \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/srv6-nat-cni ./cmd/srv6-nat-cni

FROM debian:bookworm-slim
# The linux dataplane shells out to nft (nftables), ip (iproute2) and
# conntrack; gratuitous ARP / unsolicited NA are sent from Go (raw sockets).
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables iproute2 conntrack ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/srv6-nat /usr/local/bin/srv6-nat
# the CNI chain plugin; the agent copies it to the host's CNI bin dir as "srv6-nat"
COPY --from=build /out/srv6-nat-cni /usr/local/bin/srv6-nat-cni
ENTRYPOINT ["/usr/local/bin/srv6-nat"]
