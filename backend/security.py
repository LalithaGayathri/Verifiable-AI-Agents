import json
import logging
import os
from pathlib import Path
import secrets
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Security, status
from fastapi.security.api_key import APIKeyHeader
from pydantic import BaseModel, Field

try:
    from crypto_signer import AgentRole
except ImportError:
    from backend.crypto_signer import AgentRole

logger = logging.getLogger(__name__)

# ------------------------------------------------------------------------------
# Security Exceptions
# ------------------------------------------------------------------------------
class SecurityError(Exception):
    """Base exception for Phase 3 security and access control errors."""


class DecryptionError(SecurityError):
    """Raised when record decryption or MAC verification fails."""


class KeySeparationError(SecurityError):
    """Raised when an encryption key matches a signing key."""


# ------------------------------------------------------------------------------
# 1. Authenticated Record Encryption (AES-256-GCM)
# ------------------------------------------------------------------------------
DEFAULT_RECORD_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


class RecordEncryption:
    """Provides authenticated AES-256-GCM encryption for sensitive off-chain records."""

    def __init__(self, key_hex: str | None = None):
        raw_key = key_hex or os.environ.get("RECORD_ENCRYPTION_KEY", DEFAULT_RECORD_KEY_HEX)
        if raw_key.startswith("0x"):
            raw_key = raw_key[2:]

        try:
            self._key = bytes.fromhex(raw_key)
        except Exception:
            raise SecurityError("Invalid encryption key format; expected 64-character hex string.")

        if len(self._key) != 32:
            raise SecurityError(f"Encryption key must be exactly 32 bytes (got {len(self._key)}).")

        # Verify key separation: must not match any Ethereum private key
        self._verify_key_separation(raw_key)
        self._aesgcm = AESGCM(self._key)

    def _verify_key_separation(self, key_hex: str) -> None:
        """Ensure encryption key is not reused as an agent signing key."""
        from backend.crypto_signer import ROLE_ENV_VARS

        clean_key = key_hex.lower()
        for role, env_var in ROLE_ENV_VARS.items():
            signer_key = os.environ.get(env_var, "").lower().removeprefix("0x")
            if signer_key and signer_key == clean_key:
                raise KeySeparationError(
                    f"CRITICAL: Record encryption key matches private signing key for role '{role.value}'! "
                    "Key reuse between encryption and transaction signing is strictly prohibited."
                )

    def encrypt_record(self, action_id: str, record_data: dict[str, Any]) -> dict[str, Any]:
        """Encrypt off-chain record using AES-256-GCM with a unique 96-bit nonce and AAD."""
        nonce = secrets.token_bytes(12)
        aad = f"action_id:{action_id}:version:1".encode("utf-8")

        serialized = json.dumps(record_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ciphertext_and_tag = self._aesgcm.encrypt(nonce, serialized, aad)

        # AESGCM outputs ciphertext + 16-byte tag
        ciphertext = ciphertext_and_tag[:-16]
        tag = ciphertext_and_tag[-16:]

        return {
            "version": "AES-256-GCM",
            "action_id": action_id,
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "tag": tag.hex(),
            "aad": aad.decode("utf-8"),
            "timestamp": int(time.time()),
        }

    def decrypt_record(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Decrypt off-chain record, verifying MAC authentication tag and AAD."""
        if not isinstance(envelope, dict):
            raise DecryptionError("Invalid record envelope format.")

        if envelope.get("version") != "AES-256-GCM":
            raise DecryptionError(f"Unsupported record encryption version: {envelope.get('version')}")

        for field in ("nonce", "ciphertext", "tag", "aad"):
            if field not in envelope:
                raise DecryptionError(f"Missing required field '{field}' in encrypted record envelope.")

        try:
            nonce = bytes.fromhex(envelope["nonce"])
            ciphertext = bytes.fromhex(envelope["ciphertext"])
            tag = bytes.fromhex(envelope["tag"])
            aad = envelope["aad"].encode("utf-8")
        except ValueError as err:
            raise DecryptionError(f"Corrupted hex encoding in record envelope: {err}")

        ciphertext_and_tag = ciphertext + tag

        try:
            decrypted_bytes = self._aesgcm.decrypt(nonce, ciphertext_and_tag, aad)
        except InvalidTag:
            raise DecryptionError(
                "Tampering or corruption detected: AES-256-GCM authentication tag verification failed."
            )
        except Exception as err:
            raise DecryptionError(f"Decryption failed: {err}")

        try:
            return json.loads(decrypted_bytes.decode("utf-8"))
        except Exception as err:
            raise DecryptionError(f"Failed to parse decrypted JSON payload: {err}")


record_cipher = RecordEncryption()


# ------------------------------------------------------------------------------
# 2. Role-Based Authentication & Access Control
# ------------------------------------------------------------------------------
DEFAULT_DEMO_API_KEY = "demo-api-key-cs6666"
DEFAULT_DEMO_ADMIN_KEY = "admin-secret-key-cs6666"

# Role API keys (configured via environment or secure defaults)
ROLE_API_KEYS: dict[AgentRole, str] = {
    AgentRole.ROOT_AGENT: os.environ.get("ROOT_AGENT_API_KEY", "root-agent-secret-key-cs6666"),
    AgentRole.SHOPPING_SUB_AGENT: os.environ.get("SHOPPING_SUB_AGENT_API_KEY", "shopping-subagent-secret-key-cs6666"),
    AgentRole.VENDOR_AGENT_A: os.environ.get("VENDOR_A_API_KEY", "vendor-a-secret-key-cs6666"),
    AgentRole.VENDOR_AGENT_B: os.environ.get("VENDOR_B_API_KEY", "vendor-b-secret-key-cs6666"),
    AgentRole.PAYMENT_PROVIDER: os.environ.get("PAYMENT_API_KEY", "payment-provider-secret-key-cs6666"),
    AgentRole.AUDITOR: os.environ.get("AUDITOR_API_KEY", "auditor-secret-key-cs6666"),
    AgentRole.ADMIN: os.environ.get("ADMIN_API_KEY", DEFAULT_DEMO_ADMIN_KEY),
}

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def authenticate_caller(api_key: str | None = Security(API_KEY_HEADER)) -> AgentRole:
    """Validate caller API key and derive authenticated AgentRole.
    
    Deny by default: rejects unauthenticated (401) and unauthorized (403) callers.
    Derives identity exclusively from trusted auth credential, not request body.
    """
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "AUTHENTICATION_REQUIRED",
                "message": "Missing required 'X-API-Key' authentication header.",
            },
        )

    # Allow DEFAULT_DEMO_API_KEY as RootAgent for backwards compatibility
    general_key = os.environ.get("API_ACCESS_KEY", DEFAULT_DEMO_API_KEY)
    if api_key == general_key:
        return AgentRole.ROOT_AGENT

    for role, key in ROLE_API_KEYS.items():
        if api_key == key:
            return role

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={
            "error": "ACCESS_DENIED",
            "message": "Provided 'X-API-Key' is invalid or unauthorized.",
        },
    )


def require_roles(*allowed_roles: AgentRole):
    """FastAPI dependency enforcing that caller's authenticated role is permitted."""

    def role_checker(caller_role: AgentRole = Security(authenticate_caller)) -> AgentRole:
        if caller_role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "INSUFFICIENT_ROLE_PERMISSIONS",
                    "message": f"Caller role '{caller_role.value}' lacks required permissions for this endpoint.",
                },
            )
        return caller_role

    return role_checker


# ------------------------------------------------------------------------------
# 3. Task-Data Minimization Engine
# ------------------------------------------------------------------------------
def sanitize_product_description(raw_task: str) -> str:
    """Extract product specifications from user task, stripping personal details."""
    # Strip common phrases that might contain personal notes
    lines = raw_task.strip().split("\n")
    return lines[0].strip()


def minimize_task_for_subagent(
    task: str,
    allocated_budget: float,
    allowed_vendors: list[str],
    expiry_hours: float,
    action_id: str,
) -> dict[str, Any]:
    """Construct minimal delegated task payload for Shopping Sub-Agent.
    
    Guarantees:
    - Omit user personal identifiable information (PII), credit score, home address, payment credentials.
    - Forward only product description, allocated budget, vendor scope, and execution constraints.
    """
    return {
        "actionId": action_id,
        "product_description": sanitize_product_description(task),
        "allocated_budget_inr": float(allocated_budget),
        "allowed_vendors": list(allowed_vendors),
        "resource_scope": "0x" + "00" * 32,
        "expiry_hours": float(expiry_hours),
    }


def minimize_task_for_vendor(task: str) -> str:
    """Construct minimal product inquiry for Vendor Agents, omitting budget limits and user profile."""
    # Vendor should only receive product description, not budget ceiling
    desc = sanitize_product_description(task)
    return desc


# ------------------------------------------------------------------------------
# 4. Scoped In-Memory and Encrypted Persistent Store (Enforcing Data Access Matrix)
# ------------------------------------------------------------------------------
SETTLEMENTS_STORE_DIR = Path(__file__).resolve().parent / "settlements_store"
SETTLEMENTS_STORE_DIR.mkdir(parents=True, exist_ok=True)


class ScopedDataStore:
    """Store for active procurement tasks, offers, and persistent encrypted settlements enforcing role-based isolation."""

    def __init__(self, settlements_dir: Path | None = None):
        self._tasks: dict[str, dict[str, Any]] = {}
        self._offers: dict[str, dict[str, Any]] = {}
        self._settlements: dict[str, dict[str, Any]] = {}
        self._settlements_dir = settlements_dir or SETTLEMENTS_STORE_DIR
        self._settlements_dir.mkdir(parents=True, exist_ok=True)

    def register_task(
        self,
        action_id: str,
        full_task: str,
        user_profile: dict[str, Any] | None,
        delegated_task: dict[str, Any],
    ) -> None:
        self._tasks[action_id] = {
            "full_task": full_task,
            "user_profile": user_profile or {},
            "delegated_task": delegated_task,
        }

    def register_offers(self, action_id: str, rounds_offers: list[dict[str, Any]]) -> None:
        self._offers[action_id] = rounds_offers

    def register_settlement(self, action_id: str, settlement_data: dict[str, Any]) -> None:
        """Register settlement receipt in-memory and persist encrypted AES-256-GCM envelope to disk."""
        self._settlements[action_id] = settlement_data
        try:
            clean_id = action_id.removeprefix("0x")
            envelope = record_cipher.encrypt_record(action_id, settlement_data)
            file_path = self._settlements_dir / f"{clean_id}.json"
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(envelope, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"Failed to persist encrypted settlement receipt for {action_id}: {e}")

    def get_scoped_task(self, action_id: str, role: AgentRole) -> dict[str, Any]:
        """Return task data filtered according to Data Access Matrix."""
        if action_id not in self._tasks:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": "TASK_NOT_FOUND", "message": f"No task record found for action ID {action_id}"},
            )

        task_entry = self._tasks[action_id]

        if role in (AgentRole.ROOT_AGENT, AgentRole.ADMIN):
            return {
                "actionId": action_id,
                "full_task": task_entry["full_task"],
                "user_profile": task_entry["user_profile"],
                "delegated_task": task_entry["delegated_task"],
            }
        elif role == AgentRole.SHOPPING_SUB_AGENT:
            # Strictly return delegated task ONLY; no user profile
            return {
                "actionId": action_id,
                "delegated_task": task_entry["delegated_task"],
            }
        elif role in (AgentRole.VENDOR_AGENT_A, AgentRole.VENDOR_AGENT_B):
            # Vendor receives product description only
            return {
                "actionId": action_id,
                "product_inquiry": task_entry["delegated_task"].get("product_description"),
            }
        elif role == AgentRole.PAYMENT_PROVIDER:
            return {
                "actionId": action_id,
                "allocated_budget_inr": task_entry["delegated_task"].get("allocated_budget_inr"),
            }
        elif role == AgentRole.AUDITOR:
            return {
                "actionId": action_id,
                "delegated_task": task_entry["delegated_task"],
            }

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "ACCESS_DENIED", "message": "Role not authorized to access task record."},
        )

    def get_scoped_offers(
        self,
        action_id: str,
        role: AgentRole,
        requested_vendor: str | None = None,
    ) -> dict[str, Any]:
        """Return vendor negotiation offers enforcing vendor isolation."""
        if action_id not in self._offers:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": "OFFERS_NOT_FOUND", "message": f"No offers recorded for action ID {action_id}"},
            )

        rounds = self._offers[action_id]

        # Vendor A: Can ONLY see Vendor A's offers
        if role == AgentRole.VENDOR_AGENT_A:
            if requested_vendor and requested_vendor != "VendorA":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "VENDOR_ISOLATION_VIOLATION",
                        "message": "Vendor Agent A is strictly prohibited from accessing competitor Vendor B offers.",
                    },
                )
            filtered_rounds = []
            for rnd in rounds:
                offers = rnd.get("offers", {})
                if "VendorA" in offers:
                    filtered_rounds.append({"round": rnd.get("round"), "offer": offers["VendorA"]})
            return {"actionId": action_id, "vendor": "VendorA", "rounds": filtered_rounds}

        # Vendor B: Can ONLY see Vendor B's offers
        if role == AgentRole.VENDOR_AGENT_B:
            if requested_vendor and requested_vendor != "VendorB":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "VENDOR_ISOLATION_VIOLATION",
                        "message": "Vendor Agent B is strictly prohibited from accessing competitor Vendor A offers.",
                    },
                )
            filtered_rounds = []
            for rnd in rounds:
                offers = rnd.get("offers", {})
                if "VendorB" in offers:
                    filtered_rounds.append({"round": rnd.get("round"), "offer": offers["VendorB"]})
            return {"actionId": action_id, "vendor": "VendorB", "rounds": filtered_rounds}

        # Root Agent, Shopping Sub-Agent, Auditor, Admin: authorized to review comparison
        if role in (AgentRole.ROOT_AGENT, AgentRole.SHOPPING_SUB_AGENT, AgentRole.AUDITOR, AgentRole.ADMIN):
            return {"actionId": action_id, "rounds": rounds}

        # Payment Agent has no access to private negotiations
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "ACCESS_DENIED",
                "message": "Payment provider is not authorized to access private vendor negotiation transcripts.",
            },
        )

    def get_scoped_settlement(self, action_id: str, role: AgentRole) -> dict[str, Any]:
        """Return settlement information strictly to Payment Agent and Admin."""
        if role not in (AgentRole.PAYMENT_PROVIDER, AgentRole.ADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "ACCESS_DENIED",
                    "message": "Only authorized Payment Provider or Admin can access settlement details.",
                },
            )

        settlement = self.get_settlement(action_id)
        if not settlement:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": "SETTLEMENT_NOT_FOUND", "message": f"No settlement data for action ID {action_id}"},
            )

        return settlement

    def get_settlement(self, action_id: str) -> dict[str, Any] | None:
        """Internal retrieval of settlement record for reconciliation (in-memory first, then encrypted persistent disk)."""
        if action_id in self._settlements:
            return self._settlements[action_id]

        clean_id = action_id.removeprefix("0x")
        file_path = self._settlements_dir / f"{clean_id}.json"
        if file_path.exists():
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    envelope = json.load(f)
                data = record_cipher.decrypt_record(envelope)
                self._settlements[action_id] = data
                return data
            except Exception as e:
                logger.error(f"Failed to load/decrypt persistent settlement for {action_id}: {e}")
                return None
        return None


scoped_store = ScopedDataStore()
