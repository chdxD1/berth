"""World-side server and pod-side client of hack/spike/vxlan.sh.

serve: TCP 9000 replies with the peer address and port it saw, TCP 9003 with
300 kB of zeros, both on IPv4 and IPv6.
get HOST PORT: connects and copies what the server sends to stdout.
"""
import socket
import sys
import threading


def serve(fam, port, bulk):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", port))
    s.listen(16)
    while True:
        c, peer = s.accept()
        try:
            c.sendall(b"\0" * 300000 if bulk else f"{peer[0]} {peer[1]}\n".encode())
        except OSError:
            pass
        c.close()


if sys.argv[1] == "serve":
    for fam in (socket.AF_INET, socket.AF_INET6):
        for port, bulk in ((9000, False), (9003, True)):
            threading.Thread(target=serve, args=(fam, port, bulk), daemon=True).start()
    threading.Event().wait(60)
else:
    try:
        s = socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=4)
        s.settimeout(6)
        while True:
            b = s.recv(65536)
            if not b:
                break
            sys.stdout.buffer.write(b)
    except OSError as e:
        sys.stdout.write(f"error {e}\n")
