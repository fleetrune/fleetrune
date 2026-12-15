#!/usr/bin/env python3
"""A stand-in for the parts of the GitHub API that publishing a release uses.

Used by scripts/release-rehearsal.sh: GoReleaser publishes to this server on
127.0.0.1 instead of GitHub. It keeps nothing but a log of the requests, one
JSON object per line, with the token, so that the rehearsal can check what was
sent where and with which token. Use made-up tokens only.

Usage: fake-github.py PORTFILE LOGFILE   (stops when it gets a SIGTERM)
"""
import base64
import http.server
import json
import re
import sys

portfile, logfile = sys.argv[1:3]
log = open(logfile, "a", buffering=1)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        path = self.path.split("?")[0]
        entry = {
            "method": self.command,
            "path": self.path,
            "token": self.headers.get("Authorization", "").split(" ")[-1],
            "bytes": length,
        }
        content = re.search(r"/repos/([^/]+/[^/]+)/contents/(.+)$", path)
        if content and self.command == "PUT":
            entry["file"] = base64.b64decode(json.loads(raw)["content"]).decode()
        log.write(json.dumps(entry) + "\n")

        base = "http://127.0.0.1:%d" % self.server.server_address[1]
        release = {
            "id": 1, "draft": True, "name": "rehearsal", "body": "", "assets": [],
            "html_url": base + "/release", "upload_url": base + "/upload{?name,label}",
        }
        if path.endswith("/rate_limit"):
            limit = {"limit": 5000, "remaining": 5000, "reset": 4102444800}
            return self.reply(200, {"resources": {"core": limit}, "rate": limit})
        if content and self.command == "PUT":
            return self.reply(201, {"content": {"sha": "0" * 40}, "commit": {"sha": "0" * 40}})
        if content or re.search(r"/releases/tags/", path):
            return self.reply(404, {"message": "Not Found"})
        if re.search(r"/releases/1/assets$", path) or path == "/upload":
            return self.reply(201 if self.command == "POST" else 200, {"id": 2} if self.command == "POST" else [])
        if re.search(r"/releases/1$", path):
            return self.reply(200, dict(release, draft=False))
        if re.search(r"/releases$", path):
            return self.reply(201, release) if self.command == "POST" else self.reply(200, [])
        if re.search(r"/repos/[^/]+/[^/]+$", path):
            return self.reply(200, {"id": 1, "default_branch": "main"})
        if re.search(r"/branches/", path):
            return self.reply(200, {"name": "main", "commit": {"sha": "0" * 40}})
        return self.reply(200, {})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(portfile, "w") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
