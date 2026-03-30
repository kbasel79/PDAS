import hmac, hashlib, time, os, string

# Time step (seconds) for code rotation
PDAS_STEP = int(os.environ.get("PDAS_TIME_STEP", "30"))

# Allowed characters for the dynamic password
ALPHABET = string.ascii_letters + string.digits  # A–Z a–z 0–9

def generate(secret_hex: str, for_ts: int | None = None, length: int = 8) -> str:
    """
    Generate a deterministic alphanumeric dynamic password for the current time window.
    Same secret + same window => same password; next window => new password.
    """
    if for_ts is None:
        for_ts = int(time.time())
    window = for_ts // PDAS_STEP
    secret = bytes.fromhex(secret_hex)

    # HMAC-SHA256(secret, str(window))
    digest = hmac.new(secret, str(window).encode(), hashlib.sha256).digest()

    # Map digest bytes to characters in ALPHABET
    out = []
    for b in digest:
        out.append(ALPHABET[b % len(ALPHABET)])
        if len(out) == length:
            break
    return "".join(out)

class _Generator:
    """Backwards-compatible object exposing .generate(...)."""
    def generate(self, secret_hex: str, for_ts: int | None = None, length: int = 8) -> str:
        return generate(secret_hex, for_ts, length)

# This is what views.py imports
generator = _Generator()
