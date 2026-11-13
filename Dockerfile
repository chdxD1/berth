FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api ./api
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/berth ./cmd/berth \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/berth-cni ./cmd/berth-cni

FROM debian:bookworm-slim
# The linux dataplane shells out to nft (nftables), ip (iproute2) and
# conntrack; gratuitous ARP / unsolicited NA are sent from Go (raw sockets).
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables iproute2 conntrack ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/berth /usr/local/bin/berth
# the CNI chain plugin; the agent copies it to the host's CNI bin dir as "berth"
COPY --from=build /out/berth-cni /usr/local/bin/berth-cni
ENTRYPOINT ["/usr/local/bin/berth"]
