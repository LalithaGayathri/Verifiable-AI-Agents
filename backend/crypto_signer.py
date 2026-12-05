import logging
import os
from enum import Enum
from typing import Any

from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

logger = logging.getLogger(__name__)


class CryptoSignerError(Exception):
    """Base exception for cryptographic signer and key configuration errors."""


class MissingKeyError(CryptoSignerError):
    """Raised when a private key for an agent role is missing from configuration."""


class KeyMismatchError(CryptoSignerError):
    """Raised when a configured private key derives an address different from the registered address."""


class UnauthorizedSignerRoleError(CryptoSignerError):
    """Raised when an agent role attempts an action outside its cryptographic authority."""


class InvalidSignatureError(CryptoSignerError):
    """Raised when a signature verification or decoding fails."""


class AgentRole(str, Enum):
    ROOT_AGENT = "RootAgent"
    SHOPPING_SUB_AGENT = "ShoppingSubAgent"
    VENDOR_AGENT_A = "VendorAgentA"
    VENDOR_AGENT_B = "VendorAgentB"
    PAYMENT_PROVIDER = "PaymentAgent"
    AUDITOR = "Auditor"
    ADMIN = "Admin"


ROLE_ENV_VARS: dict[AgentRole, str] = {
    AgentRole.ROOT_AGENT: "ROOT_AGENT_PRIVATE_KEY",
    AgentRole.SHOPPING_SUB_AGENT: "SHOPPING_SUB_AGENT_PRIVATE_KEY",
    AgentRole.VENDOR_AGENT_A: "VENDOR_A_PRIVATE_KEY",
    AgentRole.VENDOR_AGENT_B: "VENDOR_B_PRIVATE_KEY",
    AgentRole.PAYMENT_PROVIDER: "PAYMENT_PROVIDER_PRIVATE_KEY",
    AgentRole.AUDITOR: "AUDITOR_PRIVATE_KEY",
    AgentRole.ADMIN: "ADMIN_PRIVATE_KEY",
}


class RoleSigner:
    """Cryptographic transaction and message signer strictly bounded to an agent role.
    
    Guarantees:
    - Independent key custody abstraction (software-managed for local demo).
    - Prevents cross-role key substitution (e.g. Vendor signing for ShoppingSubAgent).
    - Enforces expected address verification at load time.
    - Validates target chain ID to prevent cross-chain replay.
    - Implements EIP-712 structured authorization hashing matching ActionLedger.sol.
    - Strictly prevents private keys from entering logs, string representations, or exceptions.
    """

    def __init__(
        self,
        role: AgentRole,
        expected_address: str,
        chain_id: int,
        private_key: str | None = None,
    ):
        self.role = role
        self.expected_address = Web3.to_checksum_address(expected_address)
        self.chain_id = int(chain_id)

        # 1. Resolve private key from parameter or environment
        raw_key = private_key
        if not raw_key:
            env_var = ROLE_ENV_VARS.get(role)
            if env_var:
                raw_key = os.environ.get(env_var)

        if not raw_key:
            raise MissingKeyError(
                f"Missing private key for role '{role.value}'. "
                f"Please set environment variable '{ROLE_ENV_VARS.get(role)}'."
            )

        # 2. Instantiate eth_account Account and verify address
        try:
            self._account = Account.from_key(raw_key)
        except Exception as err:
            raise CryptoSignerError(
                f"Invalid private key format for role '{role.value}' (key parsing failed)."
            ) from None

        derived_address = Web3.to_checksum_address(self._account.address)
        if derived_address.lower() != self.expected_address.lower():
            raise KeyMismatchError(
                f"Key mismatch for role '{role.value}': Configured key derives address "
                f"'{derived_address}', but expected registered address '{self.expected_address}'."
            )

        self.address = derived_address

    def sign_transaction(self, tx_dict: dict[str, Any]) -> bytes:
        """Sign a raw Web3 transaction dictionary, validating chainId and from address."""
        # Enforce chainId verification
        tx_chain_id = tx_dict.get("chainId")
        if tx_chain_id is not None and int(tx_chain_id) != self.chain_id:
            raise CryptoSignerError(
                f"Transaction chainId {tx_chain_id} does not match signer chainId {self.chain_id}."
            )

        # Enforce from address
        tx_from = tx_dict.get("from")
        if tx_from and Web3.to_checksum_address(tx_from).lower() != self.address.lower():
            raise CryptoSignerError(
                f"Signer address {self.address} does not match transaction 'from' {tx_from}."
            )

        signed = self._account.sign_transaction(tx_dict)
        return signed.raw_transaction

    def sign_eip712_authorization(
        self,
        action_id: str | bytes,
        capability_id: str | bytes,
        vendor_address: str,
        amount: int,
        decision_hash: str | bytes,
        verifying_contract: str,
        resource_scope: str | bytes = "0x" + "00" * 32,
        nonce: int = 1,
        expiry: int | None = None,
        action_type: int = 4,
    ) -> dict[str, Any]:
        """Sign an EIP-712 structured AuthorizationRequest for ActionLedger.sol."""
        # Only ShoppingSubAgent or RootAgent can authorize action spending
        if self.role not in (AgentRole.SHOPPING_SUB_AGENT, AgentRole.ROOT_AGENT):
            raise UnauthorizedSignerRoleError(
                f"Role '{self.role.value}' is not permitted to sign action authorizations."
            )

        action_hex = action_id if isinstance(action_id, str) else "0x" + action_id.hex()
        capability_hex = capability_id if isinstance(capability_id, str) else "0x" + capability_id.hex()
        decision_hex = decision_hash if isinstance(decision_hash, str) else "0x" + decision_hash.hex()
        scope_hex = resource_scope if isinstance(resource_scope, str) else "0x" + resource_scope.hex()

        if not action_hex.startswith("0x"):
            action_hex = "0x" + action_hex
        if not capability_hex.startswith("0x"):
            capability_hex = "0x" + capability_hex
        if not decision_hex.startswith("0x"):
            decision_hex = "0x" + decision_hex
        if not scope_hex.startswith("0x"):
            scope_hex = "0x" + scope_hex

        vendor_checksum = Web3.to_checksum_address(vendor_address)
        contract_checksum = Web3.to_checksum_address(verifying_contract)
        deadline = expiry if expiry is not None else (int(Web3().eth.get_block("latest")["timestamp"]) + 86400 if False else 1999999999)

        structured_data = {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "AuthorizeAction": [
                    {"name": "actionId", "type": "bytes32"},
                    {"name": "capabilityId", "type": "bytes32"},
                    {"name": "agent", "type": "address"},
                    {"name": "vendor", "type": "address"},
                    {"name": "amount", "type": "uint256"},
                    {"name": "decisionHash", "type": "bytes32"},
                    {"name": "resourceScope", "type": "bytes32"},
                    {"name": "nonce", "type": "uint256"},
                    {"name": "expiry", "type": "uint256"},
                    {"name": "actionType", "type": "uint8"},
                ],
            },
            "primaryType": "AuthorizeAction",
            "domain": {
                "name": "VerifiableAgentActionLedger",
                "version": "2",
                "chainId": self.chain_id,
                "verifyingContract": contract_checksum,
            },
            "message": {
                "actionId": action_hex,
                "capabilityId": capability_hex,
                "agent": self.address,
                "vendor": vendor_checksum,
                "amount": int(amount),
                "decisionHash": decision_hex,
                "resourceScope": scope_hex,
                "nonce": int(nonce),
                "expiry": int(deadline),
                "actionType": int(action_type),
            },
        }

        signable = encode_typed_data(full_message=structured_data)
        signed = self._account.sign_message(signable)

        return {
            "req": {
                "actionId": action_hex,
                "capabilityId": capability_hex,
                "agent": self.address,
                "vendor": vendor_checksum,
                "amount": int(amount),
                "decisionHash": decision_hex,
                "resourceScope": scope_hex,
                "nonce": int(nonce),
                "expiry": int(deadline),
                "actionType": int(action_type),
            },
            "v": signed.v,
            "r": "0x" + signed.r.to_bytes(32, "big").hex(),
            "s": "0x" + signed.s.to_bytes(32, "big").hex(),
            "signature": signed.signature.hex(),
        }

    def __repr__(self) -> str:
        return f"<RoleSigner role={self.role.value} address={self.address} chainId={self.chain_id}>"

    def __str__(self) -> str:
        return f"RoleSigner({self.role.value}:{self.address})"


class KeyManager:
    """Manages role-specific cryptographic signers with safe address validation and key custody."""

    def __init__(
        self,
        deployments_data: dict[str, Any],
        key_overrides: dict[AgentRole | str, str] | None = None,
    ):
        self.deployments = deployments_data
        self.chain_id = int(deployments_data.get("chainId", 20260))
        self.agents_meta = deployments_data.get("agents", {})
        self.consortium_nodes = deployments_data.get("consortiumNodes", {})
        self.key_overrides = key_overrides or {}
        self._signers: dict[AgentRole, RoleSigner] = {}

    def get_expected_address(self, role: AgentRole) -> str:
        """Resolve expected address for an agent role from deployment metadata."""
        if role == AgentRole.ROOT_AGENT:
            return self.agents_meta["RootAgent"]["address"]
        elif role == AgentRole.SHOPPING_SUB_AGENT:
            return self.agents_meta["ShoppingSubAgent"]["address"]
        elif role == AgentRole.VENDOR_AGENT_A:
            return self.agents_meta["VendorAgentA"]["address"]
        elif role == AgentRole.VENDOR_AGENT_B:
            return self.agents_meta["VendorAgentB"]["address"]
        elif role == AgentRole.PAYMENT_PROVIDER:
            return self.agents_meta["PaymentAgent"]["address"]
        elif role == AgentRole.AUDITOR:
            return self.agents_meta["Auditor"]["address"]
        elif role == AgentRole.ADMIN:
            return self.consortium_nodes.get("user", "0x79b609834e65c356a3e5ac5313b074dde2364935")
        raise CryptoSignerError(f"Unknown agent role '{role}'.")

    def get_signer(self, role: AgentRole | str) -> RoleSigner:
        """Retrieve or initialize the RoleSigner for a specific role."""
        if isinstance(role, str):
            try:
                role = AgentRole(role)
            except ValueError:
                # Handle alternative role names
                mapping = {
                    "root": AgentRole.ROOT_AGENT,
                    "subagent": AgentRole.SHOPPING_SUB_AGENT,
                    "shopping": AgentRole.SHOPPING_SUB_AGENT,
                    "vendor_a": AgentRole.VENDOR_AGENT_A,
                    "vendor_b": AgentRole.VENDOR_AGENT_B,
                    "payment": AgentRole.PAYMENT_PROVIDER,
                    "auditor": AgentRole.AUDITOR,
                    "admin": AgentRole.ADMIN,
                }
                if role.lower() in mapping:
                    role = mapping[role.lower()]
                else:
                    raise CryptoSignerError(f"Unsupported role string '{role}'.")

        if role in self._signers:
            return self._signers[role]

        expected_addr = self.get_expected_address(role)
        explicit_key = self.key_overrides.get(role) or self.key_overrides.get(role.value)
        if not explicit_key:
            # Fall back to key in deployments manifest if available (e.g. test deployments)
            agent_info = self.agents_meta.get(role.value, {})
            explicit_key = agent_info.get("key")
            if not explicit_key and role == AgentRole.ADMIN:
                explicit_key = self.agents_meta.get("Admin", {}).get("key")

        signer = RoleSigner(
            role=role,
            expected_address=expected_addr,
            chain_id=self.chain_id,
            private_key=explicit_key,
        )
        self._signers[role] = signer
        return signer

    def set_key_override(self, role: AgentRole | str, private_key: str) -> None:
        """Dynamically configure a key override (primarily for isolated testing)."""
        if isinstance(role, str):
            role = AgentRole(role)
        self.key_overrides[role] = private_key
        # Invalidate cached signer
        self._signers.pop(role, None)
