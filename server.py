import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADMIN = os.environ["MUSIC_ADMIN_TOKEN"]
if len(ADMIN) < 32:
    raise SystemExit("MUSIC_ADMIN_TOKEN phải có ít nhất 32 ký tự.")
DATABASE = Path(os.environ.get("MUSIC_DB", "music.sqlite3"))
PAGE = Path(__file__).with_name("admin.html").read_bytes()


def database():
    return sqlite3.connect(DATABASE, isolation_level="IMMEDIATE")


with database() as db:
    db.execute("""CREATE TABLE IF NOT EXISTS licenses (
        id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL, expires INTEGER NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1, machine TEXT, previous_machine TEXT
    )""")


class Handler(BaseHTTPRequestHandler):
    def send_payload(self, status, payload, mime="application/json"):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(payload)

    def authorized(self):
        supplied = self.headers.get("Authorization", "").encode()
        if hmac.compare_digest(supplied, ("Bearer " + ADMIN).encode()):
            return True
        self.send_payload(401, {"error": "Mã quản trị không đúng."})
        return False

    def do_GET(self):
        if self.path == "/":
            self.send_payload(200, PAGE, "text/html; charset=utf-8")
        elif self.path == "/api/admin/licenses":
            if self.authorized():
                with database() as db:
                    db.row_factory = sqlite3.Row
                    rows = db.execute("""SELECT id, label, expires, enabled,
                        machine IS NOT NULL AS bound FROM licenses ORDER BY id DESC""")
                    self.send_payload(200, [dict(row) for row in rows])
        else:
            self.send_payload(404, {"error": "Không tìm thấy."})

    def do_POST(self):
        if self.path not in ("/api/check", "/api/admin/licenses"):
            self.send_payload(404, {"error": "Không tìm thấy."})
            return
        if self.path == "/api/admin/licenses" and not self.authorized():
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4096:
                raise ValueError()
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError()
            with database() as db:
                db.execute("BEGIN IMMEDIATE")
                now = int(time.time())
                status, result = (self.check(db, data, now) if self.path == "/api/check"
                                  else self.manage(db, data, now))
            self.send_payload(status, result)
        except (ValueError, TypeError, KeyError):
            self.send_payload(400, {"error": "Dữ liệu không hợp lệ."})
        except sqlite3.Error:
            self.send_payload(503, {"error": "Tạm thời không truy cập được dữ liệu."})

    @staticmethod
    def check(db, data, now):
        key, machine = data["key"], data["machine"]
        if not re.fullmatch(r"MUSIC-[A-Za-z0-9_-]{32}", key) or not re.fullmatch(r"[A-F0-9]{64}", machine):
            return 403, {"error": "Key hoặc mã máy không hợp lệ."}
        digest = hashlib.sha256(key.encode()).hexdigest()
        row = db.execute("SELECT id, expires, enabled, machine, previous_machine FROM licenses WHERE digest=?", (digest,)).fetchone()
        if not row or not row[2] or row[1] <= now:
            return 403, {"error": "Key không hợp lệ, đã hết hạn hoặc bị khóa."}
        if (row[3] is not None and row[3] != machine) or (row[3] is None and row[4] == machine):
            return 403, {"error": "Key đã được kích hoạt trên máy khác."}
        if row[3] is None:
            db.execute("UPDATE licenses SET machine=? WHERE id=?", (machine, row[0]))
        return 200, {"seconds": min(row[1] - now, 120)}

    @staticmethod
    def manage(db, data, now):
        action = data["action"]
        days = data.get("days")
        if action in ("create", "extend") and (type(days) is not int or not 1 <= days <= 3650):
            raise ValueError()
        if action == "create":
            label = data["label"].strip() if isinstance(data.get("label"), str) else ""
            if not label or len(label) > 120:
                raise ValueError()
            key = "MUSIC-" + secrets.token_urlsafe(24)
            db.execute("INSERT INTO licenses (digest,label,expires) VALUES (?,?,?)",
                       (hashlib.sha256(key.encode()).hexdigest(), label, now + days * 86400))
            return 201, {"key": key}

        license_id = data["id"]
        if type(license_id) is not int or not 0 < license_id < 2**63:
            raise ValueError()
        changes = {
            "lock": ("enabled=0", ()),
            "unlock": ("enabled=1", ()),
            "reset": ("previous_machine=coalesce(machine,previous_machine), machine=NULL", ()),
        }
        if action == "extend":
            clause, args = "expires=max(expires,?)+?", (now, days * 86400)
        else:
            clause, args = changes[action]
        row = db.execute(f"UPDATE licenses SET {clause} WHERE id=?", (*args, license_id))
        return (200, {"ok": True}) if row.rowcount else (404, {"error": "Không tìm thấy key."})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
