# Test tooling for the e2e "world" container and the client pods.
# socat is built with SCTP support in alpine.
FROM alpine:3.20
# coreutils: GNU date (+%N) for the leak group's timings; curl: group "metrics" scrapes from pods
RUN apk add --no-cache nmap-ncat iputils tcpdump socat iproute2 bash bind-tools coreutils curl
CMD ["sleep", "infinity"]
