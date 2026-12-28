"""
=============================================================================
Εργαστήριο 4 (Μέρος Ε) -- Αυτοματοποιημένος Έλεγχος Θωράκισης Web App
=============================================================================
Ελέγχει τους 5 μηχανισμούς ασφαλείας της εφαρμογής auth_webapp.py:
  1. Αποθήκευση κωδικών με Argon2id στη βάση SQLite.
  2. Αποτροπή Username Enumeration (ενιαίο σφάλμα HTTP 401).
  3. Rate Limiting (HTTP 429 μετά από διαδοχικές αποτυχίες).
  4. Απόρριψη GET /login, αναγέννηση Session ID & Cookie flags (HttpOnly/SameSite).
  5. Υποχρεωτικό TOTP για τον προνομιούχο λογαριασμό professor1.

Χρήση:
    python3 verify_webapp.py [--url http://127.0.0.1:5000] [--db auth_lab.db]
=============================================================================
"""

import argparse
import base64
import hashlib
import hmac
import secrets
import sqlite3
import struct
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

OPENER = build_opener(ProxyHandler({}))


def _post(url: str, data: dict, cookie_header: str | None = None):
    encoded = urlencode(data).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie_header:
        headers["Cookie"] = cookie_header
    req = Request(url, data=encoded, headers=headers, method="POST")
    try:
        with OPENER.open(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="ignore")
    except HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8", errors="ignore")


def _get(url: str):
    req = Request(url, method="GET")
    try:
        with OPENER.open(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="ignore")
    except HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="ignore")


def _gen_totp(secret_b32: str) -> str:
    key = base64.b32decode(secret_b32)
    msg = struct.pack(">Q", int(time.time()) // 30)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


def run_checks(base_url: str, db_path: Path) -> int:
    results = []

    # 1. Argon2id στη βάση SQLite
    try:
        conn = sqlite3.connect(str(db_path))
        hashes = [r[0] for r in conn.execute("SELECT password_hash FROM users").fetchall()]
        conn.close()
        ok1 = len(hashes) >= 3 and all(h.startswith("$argon2id$") for h in hashes)
    except Exception:
        ok1 = False
    results.append(("1", "Αποθήκευση με Argon2id στη ΒΔ", ok1))

    # 2. Αποτροπή Username Enumeration
    try:
        s1, _, b1 = _post(f"{base_url}/login", {"username": "no_such_user_xyz", "password": "wrong"})
        s2, _, b2 = _post(f"{base_url}/login", {"username": "verify_user", "password": "wrong_password"})
        ok2 = (s1 == 401 and s2 == 401 and b1 == b2 and "Unknown" not in b1)
    except URLError:
        print(f"[!] Αδυναμία σύνδεσης στο {base_url}. Τρέχει η εφαρμογή;")
        return 0
    results.append(("2", "Αποτροπή Username Enumeration (ενιαίο 401)", ok2))

    # 3. Rate Limiting (HTTP 429) με μοναδικό probe username για να μην μπλοκαριστούν τα επόμενα tests
    probe_user = f"rl_probe_{secrets.token_hex(4)}"
    got_429 = False
    for i in range(10):
        st, _, body = _post(f"{base_url}/login", {"username": probe_user, "password": f"guess_{i}"})
        if st == 429 or "RATE_LIMITED" in body:
            got_429 = True
            break
    results.append(("3", "Rate Limiting στο /login (HTTP 429)", got_429))

    # 4. Απόρριψη GET login + Session Fixation defense + Cookie flags
    st_get, body_get = _get(f"{base_url}/login?username=verify_user&password=UnipiVerify!2026")
    get_rejected = (st_get in (400, 403, 405)) and ("LOGIN_OK" not in body_get)

    fixed_sid = "attacker_fixed_session_id_12345"
    st_post, hdrs, body_post = _post(
        f"{base_url}/login",
        {"username": "verify_user", "password": "UnipiVerify!2026"},
        cookie_header=f"session_id={fixed_sid}",
    )
    set_cookie = ""
    for k, v in hdrs.items():
        if k.lower() == "set-cookie":
            set_cookie = v
    ok4 = (
        get_rejected
        and st_post == 200
        and "LOGIN_OK" in body_post
        and f"session_id={fixed_sid}" not in set_cookie
        and "httponly" in set_cookie.lower()
        and "samesite=lax" in set_cookie.lower()
    )
    results.append(("4", "GET reject, Session Fixation & HttpOnly/SameSite", ok4))

    # 5. Υποχρεωτικό TOTP για professor1
    st_no_totp, _, b_no_totp = _post(
        f"{base_url}/login",
        {"username": "professor1", "password": "Professor!2026Strong"},
    )
    valid_totp = _gen_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    st_ok_totp, _, b_ok_totp = _post(
        f"{base_url}/login",
        {"username": "professor1", "password": "Professor!2026Strong", "totp": valid_totp},
    )
    ok5 = (st_no_totp == 401 and "LOGIN_OK" not in b_no_totp and st_ok_totp == 200 and "LOGIN_OK" in b_ok_totp)
    results.append(("5", "Υποχρεωτικό TOTP 2FA για professor1", ok5))

    print("=" * 72)
    print(f"  ΕΛΕΓΧΟΣ ΕΦΑΡΜΟΓΗΣ WEB LOGIN ({base_url})")
    print("=" * 72)
    passed = 0
    for cid, title, ok in results:
        mark = "[✓]" if ok else "[ ]"
        status = "OK" if ok else "ΕΥΑΛΩΤΟ"
        if ok:
            passed += 1
        print(f"  {mark} {cid:<3} {title:<48} {status}")
    print("-" * 72)
    print(f"  Αποτέλεσμα: {passed}/{len(results)} έλεγχοι ασφαλείας")
    print("=" * 72)
    return passed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:5000")
    parser.add_argument("--db", default="auth_lab.db")
    args = parser.parse_args()
    run_checks(args.url.rstrip("/"), Path(args.db))


if __name__ == "__main__":
    main()
