FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api ./api
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/berth ./cmd/berth \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/berth-cni ./cmd/berth-cni

# distroless static: CA certificates (TLS to the API server), tzdata and
# /etc/passwd, nothing else: no shell, no nft / ip / conntrack. The agent
# executes no external command: nftables goes over nfnetlink (one batch per
# update), links, addresses, routes, rules and proxy neighbour entries over
# rtnetlink, conntrack over ctnetlink, sysctls to /proc/sys, gratuitous ARP /
# unsolicited NA over raw sockets, the CNI plugin is copied in Go. Runs as
# root (uid 0, the agent needs CAP_NET_ADMIN / privileged).
FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /out/berth /usr/local/bin/berth
# the CNI chain plugin; the agent copies it to the host's CNI bin dir as "berth"
COPY --from=build /out/berth-cni /usr/local/bin/berth-cni
ENTRYPOINT ["/usr/local/bin/berth"]
