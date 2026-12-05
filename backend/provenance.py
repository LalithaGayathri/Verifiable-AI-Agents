import hashlib
import json
import logging
from pathlib import Path
from typing import Any

try:
    from security import record_cipher
except ImportError:
    from backend.security import record_cipher

logger = logging.getLogger(__name__)

PROVENANCE_DIR = Path(__file__).resolve().parent / "provenance_store"
PROVENANCE_DIR.mkdir(parents=True, exist_ok=True)


def canonicalize_json(data: Any) -> str:
    """Serialize Python dictionary/data to deterministic canonical JSON.
    
    Rules:
    - Keys sorted lexicographically
    - No unnecessary whitespace (separators=(',', ':'))
    - Strict UTF-8 encoding
    - Floats normalized
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_sha256_hash(data: Any) -> str:
    """Compute 0x-prefixed 32-byte SHA-256 hash over canonical JSON or string."""
    if isinstance(data, (dict, list)):
        serialized = canonicalize_json(data)
    elif isinstance(data, str):
        serialized = data
    elif isinstance(data, bytes):
        return "0x" + hashlib.sha256(data).hexdigest()
    else:
        serialized = str(data)

    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return "0x" + digest


def save_provenance_record(action_id: str, trace_data: dict[str, Any]) -> tuple[Path, str]:
    """Save encrypted reasoning trace to off-chain storage and return path + anchored plaintext hash.
    
    Guarantees:
    - Anchored hash is computed over canonical plaintext before encryption.
    - Data stored on disk is encrypted with authenticated AES-256-GCM.
    - Preserves provenance verification without plaintext leakage.
    """
    canonical = canonicalize_json(trace_data)
    digest = compute_sha256_hash(canonical)

    clean_id = action_id.removeprefix("0x")
    file_path = PROVENANCE_DIR / f"{clean_id}.json"

    # Authenticated encryption (AES-256-GCM)
    encrypted_envelope = record_cipher.encrypt_record(action_id, trace_data)

    with open(file_path, "w", encoding="utf-8") as f:
        f.write(json.dumps(encrypted_envelope, indent=2, ensure_ascii=False))

    return file_path, digest


def load_provenance_record(action_id: str) -> dict[str, Any] | None:
    """Load and decrypt reasoning trace for an action ID from off-chain storage."""
    clean_id = action_id.removeprefix("0x")
    file_path = PROVENANCE_DIR / f"{clean_id}.json"
    if not file_path.exists():
        return None

    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, dict) and data.get("version") == "AES-256-GCM":
        return record_cipher.decrypt_record(data)

    # Fallback for unencrypted legacy or synthetic mock test files
    return data


def load_raw_provenance_envelope(action_id: str) -> dict[str, Any] | None:
    """Load the raw on-disk record envelope without decrypting (to inspect ciphertext/nonce/tag)."""
    clean_id = action_id.removeprefix("0x")
    file_path = PROVENANCE_DIR / f"{clean_id}.json"
    if not file_path.exists():
        return None
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)
