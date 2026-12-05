import json
import logging
import os
from pathlib import Path
from typing import Any

from eth_account import Account
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

try:
    from crypto_signer import (
        AgentRole,
        CryptoSignerError,
        KeyManager,
        RoleSigner,
        UnauthorizedSignerRoleError,
    )
except ImportError:
    from backend.crypto_signer import (
        AgentRole,
        CryptoSignerError,
        KeyManager,
        RoleSigner,
        UnauthorizedSignerRoleError,
    )

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
DEPLOYMENTS_FILE = BACKEND_DIR / "deployments.json"
ARTIFACTS_DIR = PROJECT_ROOT / "contracts" / "artifacts" / "contracts"

RPC_NODES = {
    "user": "http://127.0.0.1:8545",
    "vendor": "http://127.0.0.1:8546",
    "payment": "http://127.0.0.1:8547",
    "auditor": "http://127.0.0.1:8548",
}


def load_artifact_abi(contract_name: str) -> list[dict[str, Any]]:
    path = ARTIFACTS_DIR / f"{contract_name}.sol" / f"{contract_name}.json"
    if not path.exists():
        raise FileNotFoundError(f"Contract artifact not found at {path}")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
        return data["abi"]


class BlockchainService:
    """Service layer interfacing with hardened Solidity smart contracts on Besu QBFT."""

    def __init__(
        self,
        rpc_url: str | None = None,
        key_overrides: dict[AgentRole | str, str] | None = None,
        w3_instance: Web3 | None = None,
        deployments_file: Path | str | None = None,
    ):
        if rpc_url is None:
            rpc_url = os.environ.get("RPC_URL", "http://127.0.0.1:8545")
        self.rpc_url = rpc_url
        if w3_instance is not None:
            self.w3 = w3_instance
        else:
            self.w3 = Web3(
                Web3.HTTPProvider(rpc_url, request_kwargs={"headers": {"User-Agent": "curl/8.0"}, "timeout": 0.5})
            )
            # Support POA/QBFT extraData format
            try:
                self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
            except Exception:
                pass

        env_deployments = os.environ.get("DEPLOYMENTS_FILE")
        if deployments_file:
            target_deployments = Path(deployments_file)
        elif env_deployments:
            target_deployments = Path(env_deployments)
        else:
            target_deployments = DEPLOYMENTS_FILE
        with open(target_deployments, "r", encoding="utf-8") as f:
            self.deployments = json.load(f)

        self.chain_id = int(self.deployments.get("chainId", 20260))
        self.contracts_meta = self.deployments["contracts"]
        self.agents_meta = self.deployments["agents"]
        self.consortium_nodes = self.deployments.get("consortiumNodes", {})

        # Initialize role-specific KeyManager
        self.key_manager = KeyManager(self.deployments, key_overrides=key_overrides)

        # Initialize contract instances
        self.agent_registry = self.w3.eth.contract(
            address=self.w3.to_checksum_address(self.contracts_meta["AgentRegistry"]["address"]),
            abi=load_artifact_abi("AgentRegistry"),
        )
        self.permission_manager = self.w3.eth.contract(
            address=self.w3.to_checksum_address(self.contracts_meta["PermissionManager"]["address"]),
            abi=load_artifact_abi("PermissionManager"),
        )
        self.attenuation_verifier = self.w3.eth.contract(
            address=self.w3.to_checksum_address(self.contracts_meta["AttenuationVerifier"]["address"]),
            abi=load_artifact_abi("AttenuationVerifier"),
        )
        self.action_ledger = self.w3.eth.contract(
            address=self.w3.to_checksum_address(self.contracts_meta["ActionLedger"]["address"]),
            abi=load_artifact_abi("ActionLedger"),
        )
        self.consortium_governor = self.w3.eth.contract(
            address=self.w3.to_checksum_address(self.contracts_meta["ConsortiumGovernor"]["address"]),
            abi=load_artifact_abi("ConsortiumGovernor"),
        )

    def is_connected(self) -> bool:
        try:
            return self.w3.is_connected()
        except Exception:
            return False

    def verify_chain_id(self) -> bool:
        """Verify connected network chain ID matches expected deployment configuration."""
        try:
            current_id = self.w3.eth.chain_id
            return current_id == self.chain_id
        except Exception:
            return False

    def get_signer_for_role(self, role: AgentRole | str) -> RoleSigner:
        """Resolve a validated RoleSigner from KeyManager."""
        return self.key_manager.get_signer(role)

    def get_system_status(self) -> dict[str, Any]:
        """Query real-time health of all consortium validator nodes."""
        node_status = {}
        for role, url in RPC_NODES.items():
            try:
                node_w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"headers": {"User-Agent": "curl/8.0"}, "timeout": 0.5}))
                block_num = node_w3.eth.block_number
                peer_count = node_w3.net.peer_count
                node_status[role] = {
                    "online": True,
                    "url": url,
                    "blockNumber": block_num,
                    "peerCount": peer_count,
                }
            except Exception as e:
                node_status[role] = {
                    "online": False,
                    "url": url,
                    "error": str(e),
                }

        current_block = 0
        try:
            current_block = self.w3.eth.block_number
        except Exception:
            pass

        return {
            "network": "Hyperledger Besu (QBFT Consensus)",
            "chainId": self.chain_id,
            "currentBlock": current_block,
            "nodes": node_status,
            "contracts": {
                name: meta["address"] for name, meta in self.contracts_meta.items()
            },
        }

    def send_raw_transaction(
        self,
        signer_or_key: RoleSigner | str,
        contract_call,
        gas_limit: int = 1_000_000,
    ) -> dict[str, Any]:
        """Sign and broadcast a smart contract transaction using a RoleSigner.
        
        Performs dry-run simulation to catch on-chain reverts with exact revert messages.
        """
        # 1. Resolve RoleSigner or legacy private key
        if isinstance(signer_or_key, RoleSigner):
            signer = signer_or_key
            from_address = signer.address
            sign_fn = signer.sign_transaction
        elif isinstance(signer_or_key, str) and not signer_or_key.startswith("0x"):
            # Role name passed as string (e.g. "RootAgent", "PaymentAgent")
            signer = self.key_manager.get_signer(signer_or_key)
            from_address = signer.address
            sign_fn = signer.sign_transaction
        else:
            # Raw hex private key string (for backward compatibility in tests)
            account = Account.from_key(signer_or_key)
            from_address = account.address
            sign_fn = lambda tx: account.sign_transaction(tx).raw_transaction

        # 2. Dry-run simulate to detect on-chain reverts immediately
        contract_call.call({"from": from_address})

        # 3. Build transaction with exact chainId and nonce
        nonce = self.w3.eth.get_transaction_count(from_address, "pending")
        gas_price = self.w3.eth.gas_price or 0

        tx = contract_call.build_transaction({
            "from": from_address,
            "nonce": nonce,
            "gas": gas_limit,
            "gasPrice": gas_price,
            "chainId": self.chain_id,
        })

        # 4. Sign transaction via role signer
        raw_tx = sign_fn(tx)

        # 5. Broadcast to network (with automatic nonce synchronization retry)
        try:
            tx_hash = self.w3.eth.send_raw_transaction(raw_tx)
        except Exception as e:
            if "nonce too low" in str(e).lower():
                nonce = self.w3.eth.get_transaction_count(from_address, "pending")
                tx["nonce"] = nonce
                raw_tx = sign_fn(tx)
                tx_hash = self.w3.eth.send_raw_transaction(raw_tx)
            else:
                raise

        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)

        if receipt["status"] == 0:
            raise ValueError(
                f"Transaction reverted on-chain (status=0, hash={receipt['transactionHash'].hex()})"
            )

        tx_hex = receipt["transactionHash"].hex()
        if not tx_hex.startswith("0x"):
            tx_hex = "0x" + tx_hex

        return {
            "transactionHash": tx_hex,
            "blockNumber": receipt["blockNumber"],
            "gasUsed": receipt["gasUsed"],
            "status": receipt["status"],
        }

    # --- Agent Registry Queries & Governance ---
    def is_agent_active(self, agent_address: str) -> bool:
        checksum = self.w3.to_checksum_address(agent_address)
        return self.agent_registry.functions.isActive(checksum).call()

    def is_valid_agent(self, agent_address: str, expected_type: int) -> bool:
        checksum = self.w3.to_checksum_address(agent_address)
        return self.agent_registry.functions.isValidAgent(checksum, expected_type).call()

    def is_payment_provider(self, agent_address: str) -> bool:
        checksum = self.w3.to_checksum_address(agent_address)
        return self.agent_registry.functions.isPaymentProvider(checksum).call()

    def suspend_agent(self, admin_signer: RoleSigner | str, agent_address: str) -> dict[str, Any]:
        checksum = self.w3.to_checksum_address(agent_address)
        call = self.agent_registry.functions.suspendAgent(checksum)
        return self.send_raw_transaction(admin_signer, call)

    def reactivate_agent(self, admin_signer: RoleSigner | str, agent_address: str) -> dict[str, Any]:
        checksum = self.w3.to_checksum_address(agent_address)
        call = self.agent_registry.functions.reactivateAgent(checksum)
        return self.send_raw_transaction(admin_signer, call)

    def revoke_agent(self, admin_signer: RoleSigner | str, agent_address: str) -> dict[str, Any]:
        checksum = self.w3.to_checksum_address(agent_address)
        call = self.agent_registry.functions.revokeAgent(checksum)
        return self.send_raw_transaction(admin_signer, call)

    # --- Attenuation Verifier Operations ---
    def set_initial_capability(
        self,
        admin_signer: RoleSigner | str,
        cap_id: str | bytes,
        agent_address: str,
        max_per_purchase: int,
        total_budget: int,
        allowed_vendor: str,
        expires_at: int,
        resource_scope: str | bytes = "0x" + "00" * 32,
        allow_further_delegation: bool = True,
    ) -> dict[str, Any]:
        cap_bytes = bytes.fromhex(cap_id.removeprefix("0x")) if isinstance(cap_id, str) else cap_id
        scope_bytes = bytes.fromhex(resource_scope.removeprefix("0x")) if isinstance(resource_scope, str) else resource_scope
        agent_checksum = self.w3.to_checksum_address(agent_address)
        vendor_checksum = self.w3.to_checksum_address(allowed_vendor) if allowed_vendor != "0x0000000000000000000000000000000000000000" else "0x0000000000000000000000000000000000000000"

        call = self.attenuation_verifier.functions.setInitialCapability(
            cap_bytes,
            agent_checksum,
            int(max_per_purchase),
            int(total_budget),
            vendor_checksum,
            scope_bytes,
            int(expires_at),
            allow_further_delegation,
        )
        return self.send_raw_transaction(admin_signer, call)

    def delegate_capability(
        self,
        parent_signer: RoleSigner | str,
        child_address: str,
        child_budget: int,
        child_vendor: str,
        child_expiry: int,
        parent_cap_id: str | bytes | None = None,
        child_cap_id: str | bytes | None = None,
        child_max_per_purchase: int | None = None,
        child_resource_scope: str | bytes = "0x" + "00" * 32,
        child_can_delegate: bool = False,
        child_allowed_actions: int | None = None,
    ) -> dict[str, Any]:
        """Delegate capability using either hardened 9-param method, 10-param delegateWithActions, or backward-compatible overload."""
        child_checksum = self.w3.to_checksum_address(child_address)
        vendor_checksum = self.w3.to_checksum_address(child_vendor) if child_vendor != "0x0000000000000000000000000000000000000000" else "0x0000000000000000000000000000000000000000"

        if parent_cap_id is not None and child_cap_id is not None:
            p_cap_bytes = bytes.fromhex(parent_cap_id.removeprefix("0x")) if isinstance(parent_cap_id, str) else parent_cap_id
            c_cap_bytes = bytes.fromhex(child_cap_id.removeprefix("0x")) if isinstance(child_cap_id, str) else child_cap_id
            scope_bytes = bytes.fromhex(child_resource_scope.removeprefix("0x")) if isinstance(child_resource_scope, str) else child_resource_scope
            max_purchase = child_max_per_purchase if child_max_per_purchase is not None else child_budget

            if child_allowed_actions is not None:
                call = self.attenuation_verifier.functions.delegateWithActions(
                    p_cap_bytes,
                    c_cap_bytes,
                    child_checksum,
                    int(max_purchase),
                    int(child_budget),
                    vendor_checksum,
                    scope_bytes,
                    int(child_expiry),
                    child_can_delegate,
                    int(child_allowed_actions),
                )
            else:
                call = self.attenuation_verifier.functions.delegate(
                    p_cap_bytes,
                    c_cap_bytes,
                    child_checksum,
                    int(max_purchase),
                    int(child_budget),
                    vendor_checksum,
                    scope_bytes,
                    int(child_expiry),
                    child_can_delegate,
                )
        else:
            # Legacy 5-parameter delegate overload
            # Resolve parent address from signer
            if isinstance(parent_signer, RoleSigner):
                parent_addr = parent_signer.address
            elif isinstance(parent_signer, str) and not parent_signer.startswith("0x"):
                parent_addr = self.key_manager.get_signer(parent_signer).address
            else:
                parent_addr = Account.from_key(parent_signer).address

            call = self.attenuation_verifier.functions.delegate(
                self.w3.to_checksum_address(parent_addr),
                child_checksum,
                int(child_budget),
                vendor_checksum,
                int(child_expiry),
            )

        return self.send_raw_transaction(parent_signer, call)

    def check_attenuation_action(self, agent_address: str, amount: int, vendor_address: str) -> bool:
        agent_checksum = self.w3.to_checksum_address(agent_address)
        vendor_checksum = self.w3.to_checksum_address(vendor_address)
        return self.attenuation_verifier.functions.checkAction(
            agent_checksum, int(amount), vendor_checksum
        ).call()

    def get_capability(self, agent_address: str) -> dict[str, Any]:
        agent_checksum = self.w3.to_checksum_address(agent_address)
        res = self.attenuation_verifier.functions.getCapability(agent_checksum).call()
        return {
            "agent": res[0],
            "remainingBudget": res[1],
            "allowedVendor": res[2],
            "expiresAt": res[3],
            "active": res[4],
        }

    def get_capability_by_id(self, cap_id: str | bytes) -> dict[str, Any]:
        cap_bytes = bytes.fromhex(cap_id.removeprefix("0x")) if isinstance(cap_id, str) else cap_id
        res = self.attenuation_verifier.functions.getCapabilityById(cap_bytes).call()
        return {
            "capabilityId": "0x" + res[0].hex(),
            "agent": res[1],
            "parent": res[2],
            "maxPerPurchase": res[3],
            "totalBudget": res[4],
            "remainingBudget": res[5],
            "reservedBudget": res[6],
            "spentBudget": res[7],
            "allowedVendor": res[8],
            "resourceScope": "0x" + res[9].hex(),
            "validFrom": res[10],
            "expiresAt": res[11],
            "depth": res[12],
            "allowFurtherDelegation": res[13],
            "active": res[14],
        }

    def get_parent_capability_id(self, child_cap_id: str | bytes) -> str:
        c_bytes = bytes.fromhex(child_cap_id.removeprefix("0x")) if isinstance(child_cap_id, str) else child_cap_id
        parent_bytes = self.attenuation_verifier.functions.parentCapabilityId(c_bytes).call()
        return "0x" + parent_bytes.hex()

    def revoke_capability(self, admin_or_parent_signer: RoleSigner | str, cap_id: str | bytes) -> dict[str, Any]:
        cap_bytes = bytes.fromhex(cap_id.removeprefix("0x")) if isinstance(cap_id, str) else cap_id
        call = self.attenuation_verifier.functions.revokeCapability(cap_bytes)
        return self.send_raw_transaction(admin_or_parent_signer, call)

    # --- Permission Manager Operations ---
    def check_permission_action(self, agent_address: str, amount: int, vendor_address: str) -> bool:
        agent_checksum = self.w3.to_checksum_address(agent_address)
        vendor_checksum = self.w3.to_checksum_address(vendor_address)
        return self.permission_manager.functions.checkAction(
            agent_checksum, int(amount), vendor_checksum
        ).call()

    def revoke_permission(self, admin_signer: RoleSigner | str, agent_address: str) -> dict[str, Any]:
        agent_checksum = self.w3.to_checksum_address(agent_address)
        call = self.permission_manager.functions.revokePermission(agent_checksum)
        return self.send_raw_transaction(admin_signer, call)

    # --- Action Ledger Operations (Two-Phase Hardened Lifecycle) ---
    def authorize_action(
        self,
        caller_signer: RoleSigner | str,
        action_id: str | bytes,
        agent_address: str,
        vendor_address: str,
        amount: int,
        decision_hash: str | bytes,
        capability_id: str | bytes | None = None,
        resource_scope: str | bytes | None = None,
    ) -> dict[str, Any]:
        """Phase 1: Commit authorization on-chain with verified signer and anchored provenance hash."""
        action_bytes = bytes.fromhex(action_id.removeprefix("0x")) if isinstance(action_id, str) else action_id
        decision_bytes = bytes.fromhex(decision_hash.removeprefix("0x")) if isinstance(decision_hash, str) else decision_hash
        agent_checksum = self.w3.to_checksum_address(agent_address)
        vendor_checksum = self.w3.to_checksum_address(vendor_address)

        if capability_id is not None:
            cap_bytes = bytes.fromhex(capability_id.removeprefix("0x")) if isinstance(capability_id, str) else capability_id
            scope_bytes = bytes.fromhex(resource_scope.removeprefix("0x")) if (resource_scope and isinstance(resource_scope, str)) else (resource_scope or bytes(32))
            call = self.action_ledger.functions.authorizeAction(
                action_bytes,
                cap_bytes,
                agent_checksum,
                vendor_checksum,
                int(amount),
                decision_bytes,
                scope_bytes,
            )
        else:
            # 5-parameter backwards compatible overload
            call = self.action_ledger.functions.authorizeAction(
                action_bytes,
                agent_checksum,
                vendor_checksum,
                int(amount),
                decision_bytes,
            )

        return self.send_raw_transaction(caller_signer, call)

    def authorize_action_with_sig(
        self,
        relayer_signer: RoleSigner | str,
        req: dict[str, Any],
        v: int,
        r: str | bytes,
        s: str | bytes,
    ) -> dict[str, Any]:
        """Phase 1: Authorize action on-chain using an EIP-712 structured cryptographic signature."""
        r_bytes = bytes.fromhex(r.removeprefix("0x")) if isinstance(r, str) else r
        s_bytes = bytes.fromhex(s.removeprefix("0x")) if isinstance(s, str) else s

        req_tuple = (
            bytes.fromhex(req["actionId"].removeprefix("0x")),
            bytes.fromhex(req["capabilityId"].removeprefix("0x")),
            self.w3.to_checksum_address(req["agent"]),
            self.w3.to_checksum_address(req["vendor"]),
            int(req["amount"]),
            bytes.fromhex(req["decisionHash"].removeprefix("0x")),
            bytes.fromhex(req["resourceScope"].removeprefix("0x")),
            int(req["nonce"]),
            int(req["expiry"]),
            int(req.get("actionType", 4)),
        )

        call = self.action_ledger.functions.authorizeActionWithSig(
            req_tuple,
            int(v),
            r_bytes,
            s_bytes,
        )
        return self.send_raw_transaction(relayer_signer, call)

    def complete_action(
        self,
        caller_signer: RoleSigner | str,
        action_id: str | bytes,
        result_hash: str | bytes,
    ) -> dict[str, Any]:
        """Phase 2: Commit execution completion on-chain.
        
        Strictly restricted on-chain to registered Payment Provider or Administrator.
        """
        action_bytes = bytes.fromhex(action_id.removeprefix("0x")) if isinstance(action_id, str) else action_id
        result_bytes = bytes.fromhex(result_hash.removeprefix("0x")) if isinstance(result_hash, str) else result_hash

        call = self.action_ledger.functions.completeAction(action_bytes, result_bytes)
        return self.send_raw_transaction(caller_signer, call)

    def get_action(self, action_id: str | bytes) -> dict[str, Any]:
        action_bytes = bytes.fromhex(action_id.removeprefix("0x")) if isinstance(action_id, str) else action_id
        record = self.action_ledger.functions.getAction(action_bytes).call()
        status_map = {0: "None", 1: "Authorized", 2: "Completed", 3: "Rejected"}
        return {
            "actionId": "0x" + record[0].hex(),
            "agent": record[1],
            "vendor": record[2],
            "amount": record[3],
            "decisionHash": "0x" + record[4].hex(),
            "resultHash": "0x" + record[5].hex(),
            "timestamp": record[6],
            "status": status_map.get(record[7], "Unknown"),
            "statusCode": record[7],
        }
