"""チャットと管理コンソールで共通に使う小さな関数（標準ライブラリだけで実装）。"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional

PBKDF2_ITERATIONS = 60000
TOTP_STEP = 30
TOTP_DIGITS = 6


def hash_password(password: str, salt_hex: Optional[str] = None, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt_hex = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations)
    return f"pbkdf2_sha256${iterations}${salt_hex}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt_hex, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
    except (ValueError, TypeError, AttributeError):
        return False
    return hmac.compare_digest(dk.hex(), digest)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token(prefix: str) -> str:
    return f"{prefix}-{secrets.token_urlsafe(32)}"


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token or len(token) > 200:
        return None
    return token


def totp(secret_b32: str, for_time: Optional[float] = None) -> str:
    """RFC 6238（HMAC-SHA1・30秒・6桁）。"""
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int((time.time() if for_time is None else for_time) // TOTP_STEP)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return f"{code:0{TOTP_DIGITS}d}"


def verify_totp(secret_b32: str, otp: Optional[str], window: int = 1) -> bool:
    """前後1枠（30秒）まで許して照合する。使用済みのコードかどうかは見ていない（同じコードを再利用できる）。"""
    if not otp or len(otp) != TOTP_DIGITS or not otp.isdigit():
        return False
    now = time.time()
    return any(hmac.compare_digest(totp(secret_b32, now + i * TOTP_STEP), otp) for i in range(-window, window + 1))
