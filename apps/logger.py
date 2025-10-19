# apps/logger.py
import re
import json
import os
from datetime import datetime
from cryptography.fernet import Fernet
from typing import Dict, Any

KEY_FILE = os.path.join(os.path.dirname(__file__), "..", "logkey.key")
AUDIT_FILE = os.path.join(os.path.dirname(__file__), "..", "ai_sentinel_audit.log.enc")

def ensure_key() -> bytes:
    # create key file if missing (demo only). In prod use secure KMS.
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
    with open(KEY_FILE, "rb") as f:
        return f.read()

FERNET = Fernet(ensure_key())

# ------------ masking helpers ------------
EMAIL_RE = re.compile(r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)")
LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{32,}")  # naive token matcher
CRED_PAIR_RE = re.compile(r"(?i)(password|pass|pwd|secret|api[_-]?key)\s*[:=]\s*([^\s,;]+)")

def mask_prompt_text(prompt: str) -> str:
    p = prompt
    # mask emails
    p = EMAIL_RE.sub("[REDACTED_EMAIL]", p)
    # mask long tokens
    p = LONG_TOKEN_RE.sub("[REDACTED_TOKEN]", p)
    # mask credential assignments like "password: blah"
    p = CRED_PAIR_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", p)
    # optional: collapse whitespace
    p = re.sub(r"\s+", " ", p).strip()
    return p

# ------------ auditing (encrypt + append) ------------
def audit_record(masked_prompt: str, decision: Dict[str, Any], meta: Dict[str, Any] | None = None):
    record = {
        "time": datetime.utcnow().isoformat(),
        "masked_prompt": masked_prompt,
        "decision": decision,
        "meta": meta or {}
    }
    payload = json.dumps(record, ensure_ascii=False).encode("utf-8")
    token = FERNET.encrypt(payload)
    # append token with newline
    os.makedirs(os.path.dirname(AUDIT_FILE), exist_ok=True)
    with open(AUDIT_FILE, "ab") as f:
        f.write(token + b"\n")

# ------------ helper to decrypt logs (for operator use) ------------
def decrypt_audit_file() -> list:
    """Return list of dict records (decrypted). Operator-only helper."""
    if not os.path.exists(AUDIT_FILE):
        return []
    records = []
    with open(AUDIT_FILE, "rb") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                raw = FERNET.decrypt(line)
                rec = json.loads(raw.decode("utf-8"))
                records.append(rec)
            except Exception:
                # skip invalid lines
                continue
    return records
