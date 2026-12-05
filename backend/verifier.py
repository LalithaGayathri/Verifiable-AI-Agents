import copy
import json
import logging
from typing import Any

try:
    from blockchain import BlockchainService
    from provenance import canonicalize_json, compute_sha256_hash, load_provenance_record
except ImportError:
    from backend.blockchain import BlockchainService
    from backend.provenance import canonicalize_json, compute_sha256_hash, load_provenance_record

logger = logging.getLogger(__name__)


class ProvenanceVerifier:
    def __init__(self, blockchain_service: BlockchainService | None = None):
        self.blockchain = blockchain_service or BlockchainService()

    def verify_action(self, action_id: str, tampered_trace: dict[str, Any] | None = None) -> dict[str, Any]:
        """Verify an off-chain reasoning trace against the on-chain ActionLedger commitment.
        
        Args:
            action_id: The unique hex action ID.
            tampered_trace: Optional modified trace to demonstrate tamper detection.
        
        Returns:
            dict containing verification verdict, computed hash, on-chain hash, and audit details.
        """
        # 1. Fetch on-chain record from ActionLedger
        try:
            on_chain_record = self.blockchain.get_action(action_id)
        except Exception as e:
            return {
                "verdict": "ERROR",
                "actionId": action_id,
                "message": f"Failed to retrieve on-chain action record: {e}",
                "verified": False,
            }

        if on_chain_record["statusCode"] == 0 and on_chain_record["timestamp"] == 0:
            return {
                "verdict": "NOT_FOUND",
                "actionId": action_id,
                "message": "Action ID does not exist in on-chain ActionLedger.",
                "verified": False,
            }

        anchored_hash = on_chain_record["decisionHash"].lower()

        # 2. Load off-chain trace
        if tampered_trace is not None:
            trace = tampered_trace
            is_synthetic_test = True
        else:
            trace = load_provenance_record(action_id)
            is_synthetic_test = False

        if not trace:
            return {
                "verdict": "TRACE_MISSING",
                "actionId": action_id,
                "anchoredHash": anchored_hash,
                "message": "Off-chain reasoning trace file not found in provenance store.",
                "verified": False,
            }

        # 3. Canonicalize and compute SHA-256
        computed_hash = compute_sha256_hash(trace).lower()

        # 4. Compare hashes
        matches = (computed_hash == anchored_hash)

        if matches:
            verdict = "PASS"
            message = "Cryptographic provenance verified: off-chain reasoning trace matches on-chain commitment with zero tampering."
        else:
            verdict = "FAIL"
            message = "TAMPERING DETECTED: Computed trace hash does not match anchored on-chain decision hash."

        return {
            "verdict": verdict,
            "actionId": action_id,
            "verified": matches,
            "computedHash": computed_hash,
            "anchoredHash": anchored_hash,
            "statusOnChain": on_chain_record["status"],
            "agent": on_chain_record["agent"],
            "vendor": on_chain_record["vendor"],
            "amount": on_chain_record["amount"],
            "blockTimestamp": on_chain_record["timestamp"],
            "isSyntheticTest": is_synthetic_test,
            "message": message,
        }

    def demonstrate_tampering(self, action_id: str) -> dict[str, Any]:
        """Load original trace, tamper with price/vendor, and demonstrate detection."""
        original = load_provenance_record(action_id)
        if not original:
            return {"error": "Original trace not found"}

        tampered = copy.deepcopy(original)
        # Tamper: alter the agreed price and mark as altered
        if "agreed_price" in tampered:
            tampered["agreed_price"] = tampered["agreed_price"] + 500
        else:
            tampered["agreed_price"] = 9999
        tampered["unauthorized_post_alteration"] = "Tampered price modification by adversary"

        result = self.verify_action(action_id, tampered_trace=tampered)
        return {
            "tamperingDemonstration": True,
            "originalVerification": self.verify_action(action_id),
            "tamperedVerification": result,
        }
