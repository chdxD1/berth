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
# The only binary the agent executes is nft (nftables: the table is loaded as
# one atomic `nft -f` transaction). Links, addresses, routes, rules and proxy
# neighbour entries go over rtnetlink, conntrack over ctnetlink, sysctls to
# /proc/sys, gratuitous ARP / unsolicited NA over raw sockets, all from Go.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/berth /usr/local/bin/berth
# the CNI chain plugin; the agent copies it to the host's CNI bin dir as "berth"
COPY --from=build /out/berth-cni /usr/local/bin/berth-cni
ENTRYPOINT ["/usr/local/bin/berth"]
