"""
=============================================================================
Εργαστήριο 4 (Μέρος Ε) -- Ευάλωτη Εφαρμογή Σύνδεσης (Προς Θωράκιση)
=============================================================================
Ελαφριά εφαρμογή Python + SQLite (χωρίς MySQL/Tomcat/sudo), εμπνευσμένη από
το κλασικό παράδειγμα login με 5 σκόπιμα εκπαιδευτικά κενά ασφαλείας (# BUG 1..5).

Εκκίνηση:
    python3 auth_webapp.py [--port 5000] [--db auth_lab.db]

Δοκιμαστικοί λογαριασμοί:
    student1    / kalokairi               (ρόλος: student)
    verify_user / UnipiVerify!2026        (ρόλος: student)
    professor1  / Professor!2026Strong    (ρόλος: professor, απαιτεί TOTP)
=============================================================================
"""

import argparse
import base64
import hashlib
import hmac
import html
import secrets
import sqlite3
import struct
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# Προετοιμασία Argon2id για χρήση κατά τη θωράκιση (BUG 1)
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

# In-memory store ενεργών συνόδων: sid -> {username, role, exp}
SESSIONS: dict[str, dict] = {}
# Χρόνοι αποτυχημένων προσπαθειών ανά (ip, username) για rate limiting (BUG 3)
FAILED_ATTEMPTS: dict[tuple[str, str], list[float]] = {}
# Χρησιμοποιημένα βήματα TOTP ανά χρήστη για anti-replay (BUG 5)
USED_TOTP_STEPS: dict[str, set[int]] = {}


def generate_totp(secret_b32: str, for_time: int | None = None, step: int = 30) -> str:
    cleaned = secret_b32.strip().replace(" ", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    key = base64.b32decode(cleaned)
    ts = int(time.time()) if for_time is None else int(for_time)
    msg = struct.pack(">Q", ts // step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute(
        """
        CREATE TABLE users (
            username TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT
        )
        """
    )
    # BUG 1: Αποθήκευση με απαρχαιωμένο SHA-1 και σταθερό σπασμένο salt ("[B@1a2b3c")
    # αντί για Argon2id (όπως το είδαμε στο παλιό SystemDao.java!).
    broken_salt = "[B@1a2b3c"
    seed = [
        (
            "student1",
            "student",
            hashlib.sha1(("kalokairi" + broken_salt).encode("utf-8")).hexdigest(),
            None,
        ),
        (
            "verify_user",
            "student",
            hashlib.sha1(("UnipiVerify!2026" + broken_salt).encode("utf-8")).hexdigest(),
            None,
        ),
        (
            "professor1",
            "professor",
            hashlib.sha1(("Professor!2026Strong" + broken_salt).encode("utf-8")).hexdigest(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ),
    ]
    conn.executemany(
        "INSERT INTO users (username, role, password_hash, totp_secret) VALUES (?, ?, ?, ?)",
        seed,
    )
    conn.commit()
    return conn


def render_page(title: str, body_html: str) -> bytes:
    page = f"""<!doctype html>
<html lang="el">
<head>
  <meta charset="utf-8">
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: sans-serif; max-width: 560px; margin: 40px auto; padding: 0 16px; }}
    .box {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px; background: #f8fafc; }}
    input {{ width: 100%; padding: 8px; margin: 6px 0 12px; box-sizing: border-box; }}
    button {{ padding: 10px 18px; background: #1a4a76; color: white; border: 0; border-radius: 4px; cursor: pointer; }}
    .msg {{ padding: 10px; background: #fee2e2; border-left: 4px solid #b91c1c; margin-bottom: 12px; }}
    .ok  {{ padding: 10px; background: #dcfce7; border-left: 4px solid #15803d; margin-bottom: 12px; }}
  </style>
</head>
<body>
  <h2>UniPi Auth Lab 2026</h2>
  <div class="box">{body_html}</div>
</body>
</html>"""
    return page.encode("utf-8")


def make_handler(db_conn: sqlite3.Connection):
    class AuthHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass  # Καθαρή έξοδος τερματικού κατά τις δοκιμές Hydra

        def _send_html(self, status: int, title: str, body: str, extra_headers=None):
            payload = render_page(title, body)
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def _get_cookie_sid(self) -> str | None:
            raw = self.headers.get("Cookie")
            if not raw:
                return None
            c = cookies.SimpleCookie()
            c.load(raw)
            return c["session_id"].value if "session_id" in c else None

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)

            # BUG 4 (μέρος α): Επιτρέπει login μέσω GET query params (εκθέτει κωδικούς σε URL/logs!)
            if parsed.path == "/login" and ("username" in qs or "password" in qs):
                username = qs.get("username", [""])[0]
                password = qs.get("password", [""])[0]
                totp_code = qs.get("totp", [""])[0]
                self._handle_login(username, password, totp_code)
                return

            if parsed.path == "/":
                sid = self._get_cookie_sid()
                sess = SESSIONS.get(sid) if sid else None
                if sess:
                    self._send_html(
                        200,
                        "Πίνακας Χρήστη",
                        f"<div class='ok'>LOGIN_OK: Συνδεδεμένος ως <b>{html.escape(sess['username'])}</b> "
                        f"(ρόλος: {html.escape(sess['role'])})</div>"
                        "<form method='post' action='/logout'><button type='submit'>Αποσύνδεση</button></form>",
                    )
                else:
                    self._send_html(
                        200,
                        "Σύνδεση",
                        "<form method='post' action='/login'>"
                        "<label>Username</label><input name='username' required>"
                        "<label>Password</label><input type='password' name='password' required>"
                        "<label>TOTP (προαιρετικό για student, υποχρεωτικό για professor)</label>"
                        "<input name='totp' placeholder='6-ψήφιος κωδικός'>"
                        "<button type='submit'>Σύνδεση</button></form>",
                    )
                return

            self._send_html(404, "404", "<p>Not Found</p>")

        def do_POST(self):
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="ignore")
            form = parse_qs(raw_body)

            if parsed.path == "/login":
                username = form.get("username", [""])[0]
                password = form.get("password", [""])[0]
                totp_code = form.get("totp", [""])[0]
                self._handle_login(username, password, totp_code)
                return

            if parsed.path == "/logout":
                sid = self._get_cookie_sid()
                if sid:
                    SESSIONS.pop(sid, None)
                self._send_html(
                    200,
                    "Αποσύνδεση",
                    "<p>Αποσυνδεθήκατε επιτυχώς.</p><a href='/'>Επιστροφή</a>",
                    extra_headers=[("Set-Cookie", "session_id=; Path=/; Max-Age=0")],
                )
                return

            self._send_html(404, "404", "<p>Not Found</p>")

        def _handle_login(self, username: str, password: str, totp_code: str):
            # BUG 3: Απουσία Rate Limiting! Οποιοσδήποτε μπορεί να στείλει χιλιάδες αιτήσεις/sec.

            cur = db_conn.execute(
                "SELECT role, password_hash, totp_secret FROM users WHERE username = ?",
                (username,),
            )
            row = cur.fetchone()

            # BUG 2: Username Enumeration -- διαφορετικό μήνυμα όταν δεν υπάρχει ο χρήστης!
            if row is None:
                self._send_html(
                    401,
                    "Αποτυχία Σύνδεσης",
                    f"<div class='msg'>LOGIN_FAILED: Unknown username '{html.escape(username)}'</div>",
                )
                return

            role, stored_hash, totp_secret = row

            # BUG 1 (επαλήθευση): Έλεγχος SHA-1 αντί για Argon2id
            broken_salt = "[B@1a2b3c"
            candidate_sha1 = hashlib.sha1((password + broken_salt).encode("utf-8")).hexdigest()
            if not hmac.compare_digest(candidate_sha1, stored_hash):
                self._send_html(
                    401,
                    "Αποτυχία Σύνδεσης",
                    "<div class='msg'>LOGIN_FAILED: Wrong password</div>",
                )
                return

            # BUG 5: Αγνοεί τον έλεγχο TOTP ακόμα κι αν ο χρήστης (professor1) διαθέτει totp_secret!
            _ = (totp_secret, totp_code)

            # BUG 4 (μέρος β): Session Fixation (δέχεται το session_id από το Cookie του αιτήματος)
            # και έλλειψη flags HttpOnly & SameSite=Lax στο Set-Cookie!
            existing_sid = self._get_cookie_sid()
            sid = existing_sid if existing_sid else secrets.token_urlsafe(16)
            SESSIONS[sid] = {"username": username, "role": role, "exp": time.time() + 900}

            self._send_html(
                200,
                "Επιτυχής Σύνδεση",
                f"<div class='ok'>LOGIN_OK: Καλώς ήλθατε {html.escape(username)} (role={html.escape(role)})</div>"
                "<a href='/'>Προφίλ</a>",
                extra_headers=[("Set-Cookie", f"session_id={sid}; Path=/")],
            )

    return AuthHandler


def main():
    parser = argparse.ArgumentParser(description="Auth Lab 2026 Web App (Vulnerable Starter)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--db", default="auth_lab.db")
    args = parser.parse_args()

    conn = init_db(Path(args.db))
    server = ThreadingHTTPServer((args.host, args.port), make_handler(conn))
    print(f"Εφαρμογή σε λειτουργία: http://{args.host}:{args.port} (DB: {args.db})")
    print("Λογαριασμοί: student1 / kalokairi | professor1 / Professor!2026Strong (με TOTP)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nΤερματισμός εξυπηρετητή.")
    finally:
        server.server_close()
        conn.close()


if __name__ == "__main__":
    main()
