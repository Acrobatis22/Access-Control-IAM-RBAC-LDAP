"""
=============================================================================
Εργαστήριο 4 -- Αυθεντικοποίηση & Διαχείριση Ταυτότητας (2026-27)
=============================================================================
ΤΕΤΡΑΔΙΟ ΕΡΓΑΣΙΑΣ ΦΟΙΤΗΤΗ

Εκτέλεση ελέγχων       : python3 auth_lab_student.py
Benchmark αλγορίθμων   : python3 auth_lab_student.py --bench
Παρατηρήσεις MFA / JWT : python3 auth_lab_student.py --observe
=============================================================================
"""

import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import struct
import sys
import time
from pathlib import Path

import bcrypt
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


BASE_DIR = Path(__file__).resolve().parent
FILES_DIR = BASE_DIR / "files"
if not FILES_DIR.exists():
    FILES_DIR = BASE_DIR.parent / "student" / "files"


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# =============================================================================
# ΜΕΡΟΣ 1: ΕΝΤΡΟΠΙΑ ΣΥΝΘΗΜΑΤΙΚΩΝ & ΠΟΛΙΤΙΚΗ NIST SP 800-63B-4
# =============================================================================

# -----------------------------------------------------------------------------
# Άσκηση 1.1: Εκτίμηση εντροπίας συνθηματικού (bits)
# -----------------------------------------------------------------------------
def password_entropy_bits(password: str) -> float:
    """
    Υπολογίζει την εκτιμώμενη εντροπία του συνθηματικού σε bits: H = L * log2(R),
    όπου L το μήκος σε χαρακτήρες και R το μέγεθος του ενεργού αλφαβήτου:
      - +26 αν περιέχει πεζούς λατινικούς (ASCII a-z)
      - +26 αν περιέχει κεφαλαίους λατινικούς (ASCII A-Z)
      - +10 αν περιέχει ψηφία (ASCII 0-9)
      - +33 αν περιέχει σύμβολα/κενά ASCII
      - +48 αν περιέχει μη-ASCII χαρακτήρες (π.χ. ελληνικά)
    Για κενή συμβολοσειρά επιστρέφει 0.0.
    """

    if not password:
        return 0.0

    lower = False
    upper = False
    digit = False
    ascii_sym = False
    non_ascii = False

    for character in password:
        if 'a' <= character <= 'z':
            lower = True
        elif 'A' <= character <= 'Z':
            upper = True
        elif '0' <= character <= '9':
            digit = True
        elif ord(character) < 128:
            ascii_sym = True
        else:
            non_ascii = True

    pool_size = (
        (26 if lower else 0)
        + (26 if upper else 0)
        + (10 if digit else 0)
        + (33 if ascii_sym else 0)
        + (48 if non_ascii else 0)
    )

    return len(password) * math.log2(pool_size)

# -----------------------------------------------------------------------------
# Άσκηση 1.2: Έλεγχος πολιτικής συνθηματικού κατά NIST SP 800-63B-4
# -----------------------------------------------------------------------------
def validate_password_nist(
    password: str, blocked_set: set[str], min_length: int = 8
) -> tuple[bool, str]:
    """
    Ελέγχει ένα υποψήφιο συνθηματικό σύμφωνα με τις σύγχρονες συστάσεις NIST SP 800-63B-4:
      1. Ελάχιστο μήκος (min_length, προεπιλογή 8 χαρακτήρες).
      2. Έλεγχος (case-insensitive) έναντι λίστας κοινών/παραβιασμένων κωδικών (blocked_set).
      3. ΧΩΡΙΣ αυθαίρετους κανόνες σύνθεσης (επιτρέπονται πολυσυλλαβικές φράσεις
         πρόσβασης — passphrases — μόνο με πεζά γράμματα και κενά).
    Επιστρέφει (True, μήνυμα) ή (False, αιτιολογία).
    """
    if len(password) < min_length:
        return (
            False,
            f"Το συνθηματικό πρέπει να έχει τουλάχιστον {min_length} χαρακτήρες",
        )
    normalized_blocked = {item.lower() for item in blocked_set}
    if password.lower() in normalized_blocked:
        return (
            False,
            "Το συνθηματικό περιλαμβάνεται σε λίστα κοινών/παραβιασμένων κωδικών",
        )

    return (True, "Έγκυρο")


# =============================================================================
# ΜΕΡΟΣ 2: ΑΣΦΑΛΗΣ ΑΠΟΘΗΚΕΥΣΗ (ARGON2ID, BCRYPT ΜΕ PRE-HASH, PEPPER)
# =============================================================================

_OWASP_ARGON2 = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)


# -----------------------------------------------------------------------------
# Άσκηση 2.1: Argon2id (παράμετροι OWASP)
# -----------------------------------------------------------------------------
def hash_password_argon2(password: str) -> str:
    """
    Κατακερματίζει το συνθηματικό με Argon2id (64 MiB, t=3, p=4) μέσω argon2-cffi.
    Επιστρέφει την τυπική συμβολοσειρά PHC ($argon2id$v=19$m=65536,t=3,p=4$...).
    """
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


def verify_password_argon2(password: str, hashed: str) -> bool:
    """
    Επαληθεύει το συνθηματικό έναντι Argon2id hash.
    Επιστρέφει False (χωρίς exception) αν δεν ταιριάζει ή αν το format είναι άκυρο.
    """
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


# -----------------------------------------------------------------------------
# Άσκηση 2.2: bcrypt με SHA-256 + Base64 pre-hashing (όριο 72 bytes)
# -----------------------------------------------------------------------------
def _bcrypt_prehash(password: str) -> bytes:
    """Μετατρέπει αυθαίρετου μήκους συνθηματικό σε 44 ASCII bytes (< 72)."""
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password_bcrypt(password: str, rounds: int = 12) -> bytes:
    """
    Παράγει bcrypt hash με cost factor `rounds`.
    Επειδή το bcrypt απορρίπτει/κόβει εισόδους > 72 bytes, εφαρμόστε πρώτα
    SHA-256 + Base64 (ή χρησιμοποιήστε το helper _bcrypt_prehash).
    """
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


def verify_password_bcrypt(password: str, hashed: bytes) -> bool:
    """Επαληθεύει συνθηματικό έναντι bcrypt hash (με το ίδιο SHA-256+Base64 pre-hashing)."""
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


# -----------------------------------------------------------------------------
# Άσκηση 2.3: Προσθήκη Pepper (HMAC-SHA256 + Argon2id)
# -----------------------------------------------------------------------------
def pepper_password(password: str, pepper: bytes) -> str:
    """
    Εφαρμόζει server-side pepper με HMAC-SHA256 (κλειδί το `pepper`) πριν
    από το Argon2id hashing. Έτσι, ακόμα και αν διαρρεύσει ολόκληρη η ΒΔ,
    δεν είναι δυνατός ο έλεγχος υποψηφίων χωρίς το pepper.
    """
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


def verify_peppered_password(password: str, hashed: str, pepper: bytes) -> bool:
    """Επαληθεύει συνθηματικό με το ίδιο server-side pepper + Argon2id."""
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


# =============================================================================
# ΜΕΡΟΣ 3: ΠΟΛΥΠΑΡΑΓΟΝΤΙΚΗ ΑΥΘΕΝΤΙΚΟΠΟΙΗΣΗ (TOTP RFC 6238 & WEBAUTHN)
# =============================================================================

# -----------------------------------------------------------------------------
# Άσκηση 3.1: TOTP (RFC 4226 / RFC 6238) με προστασία replay
# -----------------------------------------------------------------------------
def generate_totp(
    secret_b32: str,
    for_time: int | None = None,
    step: int = 30,
    digits: int = 6,
) -> str:
    """
    Υπολογίζει TOTP κατά RFC 6238 (HMAC-SHA1, Dynamic Truncation):
      1. Το Base32 key και το 8-byte counter (msg) παρέχονται έτοιμα.
      2. Συμπληρώστε το HMAC-SHA1 και το Dynamic Truncation (RFC 4226)
         ώστε να επιστρέφεται string μήκους `digits` με αρχικά μηδενικά.
    """
    # Έτοιμη προετοιμασία κλειδιού Base32 και 8-byte big-endian μετρητή χρόνου:
    cleaned = secret_b32.strip().replace(" ", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    key = base64.b32decode(cleaned)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step
    msg = struct.pack(">Q", counter)

    # HINT (3-5 γραμμές):
    #   digest = hmac.new(key, msg, hashlib.sha1).digest()
    #   offset = digest[-1] & 0x0F
    #   code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    #   return f"{code_int % (10 ** digits):0{digits}d}"
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


def verify_totp(
    secret_b32: str,
    code: str,
    for_time: int | None = None,
    step: int = 30,
    window: int = 1,
    used_steps: set[int] | None = None,
) -> bool:
    """
    Επαληθεύει 6/8-ψήφιο TOTP σε παράθυρο [-window, +window] βημάτων, με
    `hmac.compare_digest` και αποτροπή επανάληψης (anti-replay) μέσω `used_steps`.
    """
    # Έτοιμος έλεγχος μορφής εισόδου και υπολογισμός τρέχοντος βήματος χρόνου:
    candidate = code.strip()
    if not candidate.isdigit() or len(candidate) not in (6, 8):
        return False
    ts = int(time.time()) if for_time is None else int(for_time)
    current_step = ts // step
    digits = len(candidate)

    for delta in range(-window, window + 1):
        check_step = current_step + delta
        if check_step < 0:
            continue
        # HINT:
        #   1. Αν `used_steps is not None` και `check_step in used_steps`: continue (anti-replay!)
        #   2. Υπολογίστε `expected = generate_totp(secret_b32, for_time=check_step * step, step=step, digits=digits)`
        #   3. Συγκρίνετε με `hmac.compare_digest(expected, candidate)`. Αν ταιριάζει,
        #      προσθέστε `check_step` στο `used_steps` (αν δεν είναι None) και επιστρέψτε True.
        raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")
    return False


# -----------------------------------------------------------------------------
# Άσκηση 3.2: Προσομοίωση WebAuthn / Passkey Origin Binding (ECDSA P-256)
# -----------------------------------------------------------------------------
def webauthn_create_assertion(
    private_key: ec.EllipticCurvePrivateKey,
    rp_id: str,
    origin: str,
    challenge: bytes,
) -> dict:
    """
    Δημιουργεί απόκριση αυθεντικοποίησης (assertion) στα πρότυπα WebAuthn:
      - clientDataJSON & authenticatorData παρέχονται έτοιμα.
      - Υπογράψτε με ECDSA-SHA256 το (auth_data || SHA256(client_data))
        και επιστρέψτε dict με πεδία: client_data, authenticator_data, signature.
    """
    # Έτοιμη κατασκευή clientDataJSON (δεσμεύει origin + challenge) & authenticatorData:
    client_data = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": _b64e(challenge),
            "origin": origin,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + b"\x05\x00\x00\x00\x01"

    # HINT (3 γραμμές + return):
    #   signed_bytes = auth_data + hashlib.sha256(client_data).digest()
    #   signature = private_key.sign(signed_bytes, ec.ECDSA(hashes.SHA256()))
    #   return {"client_data": _b64e(client_data), "authenticator_data": _b64e(auth_data), "signature": _b64e(signature)}
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


def webauthn_verify_assertion(
    public_key: ec.EllipticCurvePublicKey,
    expected_rp_id: str,
    expected_origin: str,
    expected_challenge: bytes,
    assertion: dict,
) -> bool:
    """
    Επαληθεύει WebAuthn assertion στον εξυπηρετητή:
      1. Η αποκωδικοποίηση Base64URL/JSON και ο έλεγχος length παρέχονται έτοιμα.
      2. Ελέγξτε challenge, origin, SHA256(expected_rp_id) και την ECDSA υπογραφή.
    """
    try:
        # Έτοιμη αποκωδικοποίηση πεδίων & βασικοί έλεγχοι δομής:
        client_data = _b64d(assertion["client_data"])
        auth_data = _b64d(assertion["authenticator_data"])
        signature = _b64d(assertion["signature"])
        parsed = json.loads(client_data.decode("utf-8"))
        if parsed.get("type") != "webauthn.get" or len(auth_data) < 37:
            return False

        # HINT:
        #   - Ελέγξτε με hmac.compare_digest: parsed.get("challenge", "") == _b64e(expected_challenge)
        #   - Ελέγξτε με hmac.compare_digest: parsed.get("origin", "") == expected_origin  (άμυνα κατά AiTM!)
        #   - Ελέγξτε: auth_data[:32] == hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
        #   - Τέλος: signed_bytes = auth_data + hashlib.sha256(client_data).digest()
        #            public_key.verify(signature, signed_bytes, ec.ECDSA(hashes.SHA256())) -> return True
        raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")
    except (InvalidSignature, KeyError, ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return False


# =============================================================================
# ΜΕΡΟΣ 4: ΔΙΑΧΕΙΡΙΣΗ ΣΥΝΟΔΩΝ (JWT & STATEFUL SESSIONS)
# =============================================================================

# -----------------------------------------------------------------------------
# Άσκηση 4.1: Έκδοση και ασφαλής επαλήθευση JWT (HS256)
# -----------------------------------------------------------------------------
def issue_jwt(sub: str, role: str, secret: str, ttl_seconds: int = 300) -> str:
    """
    Εκδίδει JWT (HS256) με claims: sub, role, iat, exp (= iat + ttl_seconds).
    """
    now = int(time.time())
    payload = {
        "sub": sub,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    # HINT: Επιστρέψτε jwt.encode(payload, secret, algorithm="HS256")
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


def verify_jwt_secure(token: str, secret: str) -> dict:
    """
    Επαληθεύει JWT με ρητή λίστα επιτρεπόμενων αλγορίθμων (algorithms=['HS256'])
    και υποχρεωτική παρουσία των claims sub, role, iat, exp.
    """
    # HINT: Καλέστε jwt.decode(token, secret, algorithms=["HS256"], options={"require": ["exp", "iat", "sub", "role"]})
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


# -----------------------------------------------------------------------------
# Άσκηση 4.2: Αυτοέλεγχος ευπαθειών JWT (alg:none, expiry, tampering, secret)
# -----------------------------------------------------------------------------
def audit_jwt_validation(secret: str, weak_secrets: list[str]) -> dict[str, bool]:
    """
    Εκτελεί αμυντικό έλεγχο της `verify_jwt_secure` έναντι 4 κλασικών αστοχιών:
      - 'rejects_alg_none', 'rejects_expired', 'rejects_tampered', 'strong_secret'.
    Τα δοκιμαστικά πλαστά/ληγμένα tokens κατασκευάζονται έτοιμα παρακάτω·
    συμπληρώστε μόνο τους 4 ελέγχους επαλήθευσης (try/except) και την αναφορά.
    """
    report = {
        "rejects_alg_none": False,
        "rejects_expired": False,
        "rejects_tampered": False,
        "strong_secret": False,
    }

    # Έτοιμη κατασκευή 2 Base64URL τμημάτων για πλαστό token (alg:none & role:admin):
    hdr_none = _b64e(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    pl_admin = _b64e(
        json.dumps(
            {
                "sub": "attacker",
                "role": "admin",
                "iat": int(time.time()),
                "exp": int(time.time()) + 300,
            }
        ).encode("utf-8")
    )
    forged_none = f"{hdr_none}.{pl_admin}."

    # HINT για τα 4 βήματα:
    #   1. Καλέστε verify_jwt_secure(forged_none, secret) σε try/except jwt.InvalidTokenError -> report["rejects_alg_none"] = True
    #   2. Εκδώστε ληγμένο token (issue_jwt("alice", "student", secret, ttl_seconds=-10))
    #      και ελέγξτε ότι εγείρει jwt.ExpiredSignatureError -> report["rejects_expired"] = True
    #   3. Εκδώστε έγκυρο token (h, _, s = issue_jwt(...).split(".")), αντικαταστήστε το payload
    #      με `pl_admin` (f"{h}.{pl_admin}.{s}") και ελέγξτε jwt.InvalidTokenError -> report["rejects_tampered"] = True
    #   4. report["strong_secret"] = len(secret) >= 32 and secret not in set(weak_secrets)
    raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")
    return report


# -----------------------------------------------------------------------------
# Άσκηση 4.3: Διαχείριση συνόδων με επίγνωση κατάστασης (Stateful Session Store)
# -----------------------------------------------------------------------------
class StatefulSessionStore:
    """
    Διαχειρίζεται συνόδους στον εξυπηρετητή. Αποθηκεύει ΜΟΝΟ το SHA-256 του
    session ID (ώστε πιθανή διαρροή μνήμης/ΒΔ να μην εκθέτει ενεργά tokens)
    και υποστηρίζει άμεση ανάκληση (logout).
    """

    def __init__(self):
        self._sessions: dict[str, dict] = {}

    @staticmethod
    def _hash_sid(sid: str) -> str:
        return hashlib.sha256(sid.encode("utf-8")).hexdigest()

    def create_session(self, username: str, role: str, ttl_seconds: int = 900) -> str:
        """Δημιουργεί υψηλής εντροπίας sid και αποθηκεύει ΜΟΝΟ το SHA-256."""
        # HINT:
        #   sid = secrets.token_urlsafe(32)
        #   self._sessions[self._hash_sid(sid)] = {"username": username, "role": role, "exp": time.time() + ttl_seconds}
        #   return sid
        raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")

    def validate_session(self, sid: str) -> dict | None:
        """Επιστρέφει αντίγραφο των στοιχείων της συνόδου αν είναι ενεργή και άληκτη, αλλιώς None."""
        key = self._hash_sid(sid)
        record = self._sessions.get(key)
        if record is None:
            return None
        # HINT: Αν time.time() > record["exp"]: διαγράψτε το key (self._sessions.pop(key, None)) & επιστρέψτε None, αλλιώς dict(record).
        raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")

    def revoke_session(self, sid: str) -> bool:
        """Ανακαλεί άμεσα τη σύνοδο (π.χ. στο logout). Επιστρέφει True αν υπήρχε."""
        # HINT: return self._sessions.pop(self._hash_sid(sid), None) is not None
        raise NotImplementedError("TODO: [ΦΟΙΤΗΤΗΣ]")


# =============================================================================
# CLI ΠΕΙΡΑΜΑΤΑ: --bench, --observe
# =============================================================================

def run_benchmark():
    """Μέρος Β: Σύγκριση ταχύτητας SHA-256, PBKDF2, bcrypt και Argon2id."""
    print("\n--- [Μέρος Β] Benchmark αλγορίθμων Password Hashing ---")
    pw = "Correct-Horse-Battery-Staple-2026"
    pw_bytes = pw.encode("utf-8")
    salt = os.urandom(16)

    # 1. Raw SHA-256 (10.000 επαναλήψεις)
    n_sha = 10000
    t0 = time.perf_counter()
    for _ in range(n_sha):
        hashlib.sha256(salt + pw_bytes).digest()
    dt_sha = (time.perf_counter() - t0) / n_sha * 1000

    # 2. PBKDF2-HMAC-SHA256 (600.000 iterations κατά OWASP)
    t0 = time.perf_counter()
    hashlib.pbkdf2_hmac("sha256", pw_bytes, salt, 600_000)
    dt_pbkdf2 = (time.perf_counter() - t0) * 1000

    # 3. bcrypt (cost=12)
    t0 = time.perf_counter()
    bcrypt.hashpw(_bcrypt_prehash(pw), bcrypt.gensalt(rounds=12))
    dt_bcrypt = (time.perf_counter() - t0) * 1000

    # 4. Argon2id (64 MiB, t=3, p=4)
    ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
    t0 = time.perf_counter()
    ph.hash(pw)
    dt_argon = (time.perf_counter() - t0) * 1000

    rows = [
        ("Raw SHA-256 (ΕΚΤΟΣ προδιαγραφών)", dt_sha),
        ("PBKDF2-HMAC-SHA256 (600.000 iter)", dt_pbkdf2),
        ("bcrypt (cost=12)", dt_bcrypt),
        ("Argon2id (64 MiB, t=3, p=4)", dt_argon),
    ]
    print(f"  {'Αλγόριθμος':<36} {'Χρόνος / hash':>14} {'Ρυθμός (1 CPU)':>16}")
    print("  " + "-" * 68)
    for name, ms in rows:
        rate = 1000.0 / max(ms, 1e-6)
        print(f"  {name:<36} {ms:>11.3f} ms {rate:>13,.1f} /s")


def run_observe():
    """Μέρος Γ & Δ: Παρατηρήσεις για TOTP URI, επιθεώρηση JWT & ανάκληση συνόδων."""
    print("\n--- [Μέρος Γ/Δ] Παρατηρήσεις: TOTP URI, Base64URL JWT & Ανάκληση ---")
    secret_b32 = "JBSWY3DPEHPK3PXP"
    code_now = generate_totp(secret_b32)
    uri = f"otpauth://totp/UniPi-InfoSec:student1?secret={secret_b32}&issuer=UniPi-InfoSec"
    print(f"  [TOTP] URI εγγραφής QR: {uri}")
    print(f"  [TOTP] Τρέχων 6-ψήφιος κωδικός: {code_now}")

    jwt_secret = "unipi-demo-jwt-secret-key-at-least-32-bytes-long!"
    tok = issue_jwt("student1", "student", jwt_secret, ttl_seconds=600)
    hdr_b64, pl_b64, _ = tok.split(".")
    print(f"  [JWT]  Token: {tok[:55]}...")
    print(f"  [JWT]  Αποκωδικοποιημένο Header (ΧΩΡΙΣ κλειδί): {_b64d(hdr_b64).decode('utf-8')}")
    print(f"  [JWT]  Αποκωδικοποιημένο Payload (ΧΩΡΙΣ κλειδί): {_b64d(pl_b64).decode('utf-8')}")

    store = StatefulSessionStore()
    sid = store.create_session("student1", "student")
    print(f"  [Revocation] Πριν το logout -> Stateful valid? {store.validate_session(sid) is not None}, JWT valid? True")
    store.revoke_session(sid)
    try:
        jwt_still_ok = verify_jwt_secure(tok, jwt_secret)["sub"] == "student1"
    except Exception:
        jwt_still_ok = False
    print(
        f"  [Revocation] Μετά το logout -> Stateful valid? {store.validate_session(sid) is not None}, "
        f"Stateless JWT valid μέχρι το exp? {jwt_still_ok}"
    )


# =============================================================================
# ΑΥΤΟΜΑΤΟΙ ΕΛΕΓΧΟΙ (10 ασκήσεις)
# =============================================================================

def test_1_1():
    e_weak = password_entropy_bits("123456")
    e_short_complex = password_entropy_bits("A9!k2#Qp")
    e_phrase = password_entropy_bits("correct horse battery staple")
    e_greek = password_entropy_bits("ασφάλεια2026")
    assert password_entropy_bits("") == 0.0
    assert 19.0 < e_weak < 21.0
    assert 48.0 < e_short_complex < 56.0
    assert e_phrase > 140.0
    assert e_phrase > e_short_complex
    assert e_greek > 60.0


def test_1_2():
    common_file = FILES_DIR / "common_passwords.txt"
    blocked = set(common_file.read_text(encoding="utf-8").splitlines())
    ok_short, _ = validate_password_nist("abc123", blocked)
    ok_blocked, _ = validate_password_nist("Kalokairi", blocked)
    ok_phrase, _ = validate_password_nist("thalassa kai aeras xwris symbola", blocked)
    assert ok_short is False
    assert ok_blocked is False
    assert ok_phrase is True


def test_2_1():
    h = hash_password_argon2("UniPi-Passphrase-2026")
    assert h.startswith("$argon2id$")
    assert verify_password_argon2("UniPi-Passphrase-2026", h) is True
    assert verify_password_argon2("Wrong-Passphrase", h) is False
    assert verify_password_argon2("abc", "not-a-valid-hash") is False


def test_2_2():
    h = hash_password_bcrypt("UniPi-bcrypt-demo", rounds=10)
    assert h.startswith(b"$2b$") or h.startswith(b"$2a$")
    assert verify_password_bcrypt("UniPi-bcrypt-demo", h) is True
    assert verify_password_bcrypt("Wrong", h) is False
    # Έλεγχος ορίου 72 bytes (δεν πρέπει να συγκρούονται!)
    long1 = "A" * 72 + "11111111"
    long2 = "A" * 72 + "22222222"
    h_long = hash_password_bcrypt(long1, rounds=10)
    assert verify_password_bcrypt(long1, h_long) is True
    assert verify_password_bcrypt(long2, h_long) is False


def test_2_3():
    pepper_a = b"server-pepper-secret-0123456789ab"
    pepper_b = b"wrong-pepper-secret-0123456789abc"
    h = pepper_password("kalokairi", pepper_a)
    assert h.startswith("$argon2id$")
    assert verify_peppered_password("kalokairi", h, pepper_a) is True
    assert verify_peppered_password("kalokairi", h, pepper_b) is False


def test_3_1():
    # RFC 6238 Appendix B test vector (SHA-1, secret = b"12345678901234567890")
    rfc_secret = base64.b32encode(b"12345678901234567890").decode("ascii")
    assert generate_totp(rfc_secret, for_time=59, digits=8) == "94287082"
    assert generate_totp(rfc_secret, for_time=59, digits=6) == "287082"
    used: set[int] = set()
    code = generate_totp("JBSWY3DPEHPK3PXP", for_time=1_700_000_000, digits=6)
    assert verify_totp("JBSWY3DPEHPK3PXP", code, for_time=1_700_000_010, used_steps=used) is True
    # Αποτροπή επανάληψης (replay) στο ίδιο time-step
    assert verify_totp("JBSWY3DPEHPK3PXP", code, for_time=1_700_000_015, used_steps=used) is False


def test_3_2():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    challenge = os.urandom(32)
    assertion = webauthn_create_assertion(
        priv, "unipi.gr", "https://login.unipi.gr", challenge
    )
    assert webauthn_verify_assertion(
        pub, "unipi.gr", "https://login.unipi.gr", challenge, assertion
    ) is True
    # AiTM phishing σενάριο: διαφορετικό origin ή challenge -> απόρριψη
    assert webauthn_verify_assertion(
        pub, "unipi.gr", "https://unipi-login.evil.com", challenge, assertion
    ) is False
    assert webauthn_verify_assertion(
        pub, "unipi.gr", "https://login.unipi.gr", os.urandom(32), assertion
    ) is False


def test_4_1():
    secret = "lab4-jwt-signing-secret-key-2026-32bytes"
    tok = issue_jwt("alice", "student", secret, ttl_seconds=120)
    claims = verify_jwt_secure(tok, secret)
    assert claims["sub"] == "alice" and claims["role"] == "student"
    try:
        verify_jwt_secure(tok, "wrong-secret-key-0123456789012345")
        raise AssertionError("Έπρεπε να αποτύχει με λάθος secret")
    except jwt.InvalidTokenError:
        pass


def test_4_2():
    import warnings
    good_secret = "lab4-very-strong-256bit-jwt-hmac-key-2026"
    rep = audit_jwt_validation(good_secret, ["secret", "123456", "unipi"])
    assert rep == {
        "rejects_alg_none": True,
        "rejects_expired": True,
        "rejects_tampered": True,
        "strong_secret": True,
    }
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        rep_weak = audit_jwt_validation("secret", ["secret", "123456"])
    assert rep_weak["strong_secret"] is False


def test_4_3():
    store = StatefulSessionStore()
    sid = store.create_session("alice", "student", ttl_seconds=60)
    assert sid not in store._sessions  # αποθηκεύεται hash, όχι το ωμό sid
    rec = store.validate_session(sid)
    assert rec is not None and rec["username"] == "alice"
    assert store.revoke_session(sid) is True
    assert store.validate_session(sid) is None


TESTS = [
    ("1.1", "Εντροπία συνθηματικών", test_1_1),
    ("1.2", "Έλεγχος πολιτικής NIST SP 800-63B-4", test_1_2),
    ("2.1", "Argon2id hashing & επαλήθευση", test_2_1),
    ("2.2", "bcrypt με SHA-256 pre-hash (>72 B)", test_2_2),
    ("2.3", "Server-side Pepper + Argon2id", test_2_3),
    ("3.1", "TOTP (RFC 6238) & anti-replay", test_3_1),
    ("3.2", "WebAuthn origin binding (ECDSA)", test_3_2),
    ("4.1", "JWT έκδοση & αυστηρή επαλήθευση", test_4_1),
    ("4.2", "Έλεγχος ευπαθειών JWT (alg:none/exp)", test_4_2),
    ("4.3", "Stateful sessions & άμεση ανάκληση", test_4_3),
]


def run_tests():
    print("=" * 72)
    print("  ΕΡΓΑΣΤΗΡΙΟ 4: ΑΥΘΕΝΤΙΚΟΠΟΙΗΣΗ & ΔΙΑΧΕΙΡΙΣΗ ΤΑΥΤΟΤΗΤΑΣ (2026-27)")
    print("=" * 72)
    passed = total = 0
    for tid, name, fn in TESTS:
        total += 1
        try:
            fn()
            status = "OK"
            passed += 1
        except NotImplementedError:
            status = "TODO"
        except AssertionError as e:
            status = f"ΑΠΟΤΥΧΙΑ: {e}"
        except Exception as e:
            status = f"ΣΦΑΛΜΑ: {type(e).__name__}: {e}"
        mark = {"OK": "[✓]", "TODO": "[ ]"}.get(status, "[!]")
        print(f"  {mark} {tid:<4} {name:<38} {status}")
    print("-" * 72)
    print(f"  Αποτέλεσμα: {passed}/{total} ασκήσεις")
    print(f"  Python {sys.version.split()[0]}, cryptography {__import__('cryptography').__version__}")
    print("=" * 72)


if __name__ == "__main__":
    if "--bench" in sys.argv:
        run_benchmark()
    elif "--observe" in sys.argv:
        run_observe()
    else:
        run_tests()
