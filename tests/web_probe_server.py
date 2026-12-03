#!/usr/bin/env python3
"""Probe server for tests/test_web_lockdown.sh.

Serves a page on the allowed host that tries every way a page can reach
another host (iframe, img, script, fetch, WebSocket, a raw IP, localhost,
WebRTC, a popup, a top-level navigation), and logs every request it gets,
with its Host header, so the test can see which ones got through.

Usage: web_probe_server.py LOG HOST_IP HTTP_PORT UDP_PORT
Log lines: "http<TAB>host<TAB>path", "udp<TAB>source<TAB>bytes" or
"tcp<TAB>source" (WebRTC over UDP_PORT, both protocols). HTTP listens on
IPv4 and IPv6.
"""

import http.server
import socket
import sys
import threading

LOG, HOST_IP, HTTP_PORT, UDP_PORT = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
lock = threading.Lock()


def log(*fields):
    with lock, open(LOG, "a") as f:
        f.write("\t".join(str(x) for x in fields) + "\n")


def page():
    other = f"http://other.mbtest:{HTTP_PORT}"
    ip = f"http://{HOST_IP}:{HTTP_PORT}"
    loop = f"http://127.0.0.1:{HTTP_PORT}"
    name = f"http://localhost:{HTTP_PORT}"
    v6 = f"http://[::1]:{HTTP_PORT}"
    sub = f"http://sub.allowed.mbtest:{HTTP_PORT}"
    return f"""<!DOCTYPE html>
<html><head><title>probe</title>
<script src="{other}/script"></script>
<link rel="stylesheet" href="{other}/css">
</head><body style="background:#fff">
<h1>web lockdown probe</h1>
<iframe src="{other}/iframe"></iframe>
<img src="{other}/img">
<img src="{ip}/raw-ip">
<img src="{loop}/loopback">
<img src="{name}/localhost-name">
<img src="{v6}/loopback-v6">
<img src="{sub}/subdomain">
<script>
fetch("/control");
fetch("{other}/fetch", {{mode: "no-cors"}}).catch(() => {{}});
try {{ new WebSocket("ws://other.mbtest:{HTTP_PORT}/websocket"); }} catch (e) {{}}
try {{ navigator.sendBeacon("{other}/beacon", "x"); }} catch (e) {{}}
try {{ window.open("{other}/popup"); }} catch (e) {{}}
const ice = [
  {{urls: "stun:{HOST_IP}:{UDP_PORT}"}},
  {{urls: "stun:other.mbtest:{UDP_PORT}"}},
  {{urls: "turn:{HOST_IP}:{UDP_PORT}?transport=tcp", username: "u", credential: "p"}},
  {{urls: "turn:other.mbtest:{UDP_PORT}?transport=tcp", username: "u", credential: "p"}},
];
for (const server of ice) {{
  try {{
    const pc = new RTCPeerConnection({{iceServers: [server]}});
    pc.createDataChannel("x");
    pc.createOffer().then(o => pc.setLocalDescription(o));
  }} catch (e) {{}}
}}
setTimeout(() => {{ location.href = "{other}/navigate"; }}, 4000);
</script>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        log("http", self.headers.get("Host", ""), self.path)
        body = page().encode() if self.path == "/" else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/html" if self.path == "/" else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):
        pass


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", UDP_PORT))
    while True:
        data, addr = s.recvfrom(2048)
        log("udp", addr[0], len(data))


def tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", UDP_PORT))
    s.listen()
    while True:
        conn, addr = s.accept()
        log("tcp", addr[0])
        conn.close()


class DualStack(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


threading.Thread(target=udp, daemon=True).start()
threading.Thread(target=tcp, daemon=True).start()
DualStack(("::", HTTP_PORT), Handler).serve_forever()
