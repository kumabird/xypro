#!/usr/bin/env python3
"""
LocalProxy - High-performance HTTP/HTTPS proxy with web dashboard
"""

import asyncio
import json
import logging
import os
import ssl
import time
import uuid
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
import socket
import select

# ── Config ────────────────────────────────────────────────────────────────────
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8888
DASHBOARD_PORT = 8889
AUTH_USER = "admin"
AUTH_PASS = "localproxy"   # Change this!
MAX_LOG_ENTRIES = 5000
LOG_FILE = "proxy_history.json"

# ── In-memory log store ───────────────────────────────────────────────────────
history = []
history_lock = threading.Lock()
stats = {
    "total": 0, "success": 0, "error": 0, "blocked": 0,
    "bytes_sent": 0, "bytes_recv": 0,
    "start_time": time.time()
}
stats_lock = threading.Lock()

# Blocklist (add domains to block)
BLOCKLIST = set()

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("proxy")


def add_history(entry: dict):
    with history_lock:
        history.append(entry)
        if len(history) > MAX_LOG_ENTRIES:
            history.pop(0)
    # Persist to file (async-ish via thread)
    threading.Thread(target=_save_history, daemon=True).start()


def _save_history():
    with history_lock:
        data = list(history)
    try:
        with open(LOG_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def load_history():
    global history
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            with history_lock:
                history = data[-MAX_LOG_ENTRIES:]
            log.info(f"Loaded {len(history)} history entries")
        except Exception as e:
            log.warning(f"Could not load history: {e}")


# ── Proxy Handler ─────────────────────────────────────────────────────────────
class ProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # suppress default logs

    def check_auth(self):
        import base64
        auth = self.headers.get("Proxy-Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(auth[6:]).decode()
            user, pwd = decoded.split(":", 1)
            return user == AUTH_USER and pwd == AUTH_PASS
        except Exception:
            return False

    def send_auth_required(self):
        self.send_response(407, "Proxy Authentication Required")
        self.send_header("Proxy-Authenticate", 'Basic realm="LocalProxy"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_CONNECT(self):
        """Handle HTTPS tunneling"""
        if not self.check_auth():
            self.send_auth_required()
            return

        host, port_str = self.path.split(":", 1)
        port = int(port_str)
        entry_id = str(uuid.uuid4())[:8]
        ts = datetime.now(timezone.utc).isoformat()

        if host in BLOCKLIST:
            self.send_response(403, "Blocked")
            self.end_headers()
            with stats_lock:
                stats["blocked"] += 1
                stats["total"] += 1
            add_history({"id": entry_id, "ts": ts, "method": "CONNECT",
                         "host": host, "port": port, "url": self.path,
                         "status": 403, "size": 0, "duration": 0,
                         "error": "Blocked by policy"})
            return

        t0 = time.time()
        try:
            remote = socket.create_connection((host, port), timeout=10)
            self.send_response(200, "Connection Established")
            self.end_headers()

            # Tunnel data
            total_bytes = _tunnel(self.connection, remote)
            duration = round((time.time() - t0) * 1000)

            with stats_lock:
                stats["success"] += 1
                stats["total"] += 1
                stats["bytes_sent"] += total_bytes

            add_history({"id": entry_id, "ts": ts, "method": "CONNECT",
                         "host": host, "port": port, "url": self.path,
                         "status": 200, "size": total_bytes,
                         "duration": duration, "error": None})
        except Exception as e:
            duration = round((time.time() - t0) * 1000)
            try:
                self.send_response(502, "Bad Gateway")
                self.end_headers()
            except Exception:
                pass
            with stats_lock:
                stats["error"] += 1
                stats["total"] += 1
            add_history({"id": entry_id, "ts": ts, "method": "CONNECT",
                         "host": host, "port": port, "url": self.path,
                         "status": 502, "size": 0,
                         "duration": duration, "error": str(e)})

    def do_GET(self):
        self._handle_http("GET")

    def do_POST(self):
        self._handle_http("POST")

    def do_PUT(self):
        self._handle_http("PUT")

    def do_DELETE(self):
        self._handle_http("DELETE")

    def do_HEAD(self):
        self._handle_http("HEAD")

    def do_OPTIONS(self):
        self._handle_http("OPTIONS")

    def _handle_http(self, method):
        if not self.check_auth():
            self.send_auth_required()
            return

        import http.client
        import urllib.parse

        url = self.path
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        entry_id = str(uuid.uuid4())[:8]
        ts = datetime.now(timezone.utc).isoformat()

        if host in BLOCKLIST:
            self.send_response(403, "Blocked")
            self.end_headers()
            with stats_lock:
                stats["blocked"] += 1
                stats["total"] += 1
            add_history({"id": entry_id, "ts": ts, "method": method,
                         "host": host, "port": port, "url": url,
                         "status": 403, "size": 0, "duration": 0,
                         "error": "Blocked by policy"})
            return

        t0 = time.time()
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length) if length > 0 else None

            headers = {}
            for k, v in self.headers.items():
                if k.lower() not in ("proxy-authorization", "proxy-connection"):
                    headers[k] = v

            conn = http.client.HTTPConnection(host, port, timeout=15)
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            duration = round((time.time() - t0) * 1000)

            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in ("transfer-encoding",):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(resp_body)

            with stats_lock:
                stats["success"] += 1
                stats["total"] += 1
                stats["bytes_recv"] += len(resp_body)

            add_history({"id": entry_id, "ts": ts, "method": method,
                         "host": host, "port": port, "url": url,
                         "status": resp.status, "size": len(resp_body),
                         "duration": duration, "error": None})
            conn.close()
        except Exception as e:
            duration = round((time.time() - t0) * 1000)
            try:
                self.send_response(502, "Bad Gateway")
                self.end_headers()
            except Exception:
                pass
            with stats_lock:
                stats["error"] += 1
                stats["total"] += 1
            add_history({"id": entry_id, "ts": ts, "method": method,
                         "host": host or "unknown", "port": port, "url": url,
                         "status": 502, "size": 0,
                         "duration": duration, "error": str(e)})


def _tunnel(client_sock, remote_sock, chunk=65536):
    """Bidirectional tunnel, returns total bytes transferred"""
    total = 0
    client_sock.setblocking(False)
    remote_sock.setblocking(False)
    try:
        while True:
            r, _, _ = select.select([client_sock, remote_sock], [], [], 10)
            if not r:
                break
            for s in r:
                dst = remote_sock if s is client_sock else client_sock
                try:
                    data = s.recv(chunk)
                    if not data:
                        return total
                    dst.sendall(data)
                    total += len(data)
                except Exception:
                    return total
    finally:
        remote_sock.close()
    return total


# ── Dashboard API Handler ─────────────────────────────────────────────────────
DASHBOARD_HTML = open(os.path.join(os.path.dirname(__file__), "dashboard.html"),
                      encoding="utf-8").read() if os.path.exists(
    os.path.join(os.path.dirname(__file__), "dashboard.html")) else "<h1>dashboard.html not found</h1>"


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
            self._serve_html()
        elif self.path == "/api/stats":
            self._serve_json(self._get_stats())
        elif self.path.startswith("/api/history"):
            self._serve_json(self._get_history())
        elif self.path == "/api/blocklist":
            self._serve_json({"blocklist": list(BLOCKLIST)})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            data = json.loads(body)
        except Exception:
            self.send_response(400)
            self.end_headers()
            return

        if self.path == "/api/blocklist/add":
            domain = data.get("domain", "").strip()
            if domain:
                BLOCKLIST.add(domain)
            self._serve_json({"ok": True, "blocklist": list(BLOCKLIST)})
        elif self.path == "/api/blocklist/remove":
            domain = data.get("domain", "").strip()
            BLOCKLIST.discard(domain)
            self._serve_json({"ok": True, "blocklist": list(BLOCKLIST)})
        elif self.path == "/api/clear_history":
            with history_lock:
                history.clear()
            self._serve_json({"ok": True})
        else:
            self.send_response(404)
            self.end_headers()

    def _serve_html(self):
        content = DASHBOARD_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _serve_json(self, obj):
        content = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(content)

    def _get_stats(self):
        with stats_lock:
            s = dict(stats)
        s["uptime"] = round(time.time() - s.pop("start_time"))
        return s

    def _get_history(self):
        with history_lock:
            data = list(reversed(history))
        return {"count": len(data), "entries": data}


# ── Main ──────────────────────────────────────────────────────────────────────
def start_proxy():
    server = HTTPServer((PROXY_HOST, PROXY_PORT), ProxyHandler)
    log.info(f"Proxy listening on {PROXY_HOST}:{PROXY_PORT}")
    server.serve_forever()


def start_dashboard():
    server = HTTPServer(("127.0.0.1", DASHBOARD_PORT), DashboardHandler)
    log.info(f"Dashboard at http://127.0.0.1:{DASHBOARD_PORT}")
    server.serve_forever()


if __name__ == "__main__":
    load_history()
    t1 = threading.Thread(target=start_proxy, daemon=True)
    t2 = threading.Thread(target=start_dashboard, daemon=True)
    t1.start()
    t2.start()
    print(f"""
╔══════════════════════════════════════════╗
║          LocalProxy  started             ║
╠══════════════════════════════════════════╣
║  Proxy   : {PROXY_HOST}:{PROXY_PORT}              ║
║  Dashboard: http://127.0.0.1:{DASHBOARD_PORT}       ║
║  Auth    : {AUTH_USER} / {AUTH_PASS}         ║
╚══════════════════════════════════════════╝
""")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
