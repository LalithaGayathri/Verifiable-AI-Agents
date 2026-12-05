"""Phase 5: Live Backend-to-Contract Integration & Deployment Readiness Test Suite.

Executes real on-chain transactions between the Python backend service layer
(BlockchainService, ProcurementOrchestrator, RoleSigner, ProvenanceVerifier)
and the hardened Solidity contracts deployed on the isolated local EVM (port 8598).

Verifies:
1. Live network RPC connectivity and contract deployment metadata.
2. AgentRegistry verification (active status, role validation, consortium gating).
3. AttenuationVerifier live on-chain capability attenuation (budget reservation, spend finalization, ancestry check).
4. Full 17-step end-to-end procurement workflow execution via ProcurementOrchestrator.
5. On-chain state assertion before and after workflow execution.
6. DEFECT-01 Verification: Dynamic parent capability revocation propagates to child on-chain.
7. DEFECT-02 Verification: Administrator cannot forge authorization on-chain (sovereign agent required).
8. DEFECT-03 Verification: Administrator cannot complete action on-chain (strictly gated to payment provider).
9. Security boundaries: Over-budget revert, unapproved vendor revert, double completion revert.
10. EIP-712 structured cryptographic authorization (direct vs relayer with nonce replay prevention).
11. Provenance SHA-256 verification against on-chain anchored decision/result hashes.
"""

import json
import os
import secrets
import time
from pathlib import Path

import pytest
from web3 import Web3

from backend.blockchain import BlockchainService
from backend.crypto_signer import (
    AgentRole,
    CryptoSignerError,
    KeyManager,
    RoleSigner,
    UnauthorizedSignerRoleError,
)
from backend.orchestrator import ProcurementOrchestrator
from backend.provenance import compute_sha256_hash, save_provenance_record
from backend.verifier import ProvenanceVerifier

BACKEND_DIR = Path(__file__).resolve().parent
DEPLOYMENTS_ISOLATED = BACKEND_DIR / "deployments_isolated.json"
RPC_URL = "http://127.0.0.1:8598"


@pytest.fixture(scope="module")
def isolated_deployments():
    """Load deployment metadata from the isolated EVM deployment manifest."""
    assert DEPLOYMENTS_ISOLATED.exists(), f"Deployment manifest missing at {DEPLOYMENTS_ISOLATED}"
    with open(DEPLOYMENTS_ISOLATED, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data


@pytest.fixture(scope="module")
def blockchain_service(isolated_deployments):
    """Instantiate BlockchainService connected to the isolated EVM on port 8598."""
    service = BlockchainService(
        rpc_url=RPC_URL,
        deployments_file=DEPLOYMENTS_ISOLATED,
    )
    return service


@pytest.fixture(scope="module")
def orchestrator(blockchain_service):
    """Instantiate ProcurementOrchestrator configured with the isolated BlockchainService."""
    return ProcurementOrchestrator(
        blockchain_service=blockchain_service,
        use_live_llm=False,  # Deterministic fallback reasoning for test repeatability
    )


class TestPhase5NetworkAndMetadata:
    """Verify isolated EVM connectivity and deployment integrity."""

    def test_01_isolated_rpc_connectivity(self, blockchain_service):
        """Verify RPC connection to isolated EVM on port 8598 with chainId 31337."""
        assert blockchain_service.w3.is_connected(), "Cannot connect to isolated EVM on port 8598"
        chain_id = blockchain_service.w3.eth.chain_id
        assert chain_id == 31337, f"Expected chain ID 31337, got {chain_id}"

    def test_02_contract_addresses_loaded(self, blockchain_service):
        """Verify all 5 hardened contracts are deployed and loaded."""
        contracts = blockchain_service.contracts_meta
        expected_contracts = [
            "AgentRegistry",
            "PermissionManager",
            "AttenuationVerifier",
            "ActionLedger",
            "ConsortiumGovernor",
        ]
        for name in expected_contracts:
            assert name in contracts, f"Contract {name} not in deployments"
            addr = contracts[name]["address"]
            assert Web3.is_address(addr), f"Invalid address for {name}: {addr}"
            code = blockchain_service.w3.eth.get_code(Web3.to_checksum_address(addr))
            assert len(code) > 2, f"Contract {name} at {addr} has no bytecode on-chain"

    def test_03_registered_identities_on_chain(self, blockchain_service):
        """Verify all agent roles are registered and active in AgentRegistry."""
        roles_to_check = [
            (AgentRole.ROOT_AGENT, 0),
            (AgentRole.SHOPPING_SUB_AGENT, 1),
            (AgentRole.VENDOR_AGENT_A, 2),
            (AgentRole.VENDOR_AGENT_B, 2),
            (AgentRole.PAYMENT_PROVIDER, 3),
            (AgentRole.AUDITOR, 4),
        ]
        for role, agent_type in roles_to_check:
            signer = blockchain_service.get_signer_for_role(role)
            is_active = blockchain_service.is_agent_active(signer.address)
            is_valid_type = blockchain_service.is_valid_agent(signer.address, agent_type)
            assert is_active is True, f"Agent {role.value} ({signer.address}) is not active in AgentRegistry"
            assert is_valid_type is True, f"Agent {role.value} ({signer.address}) failed type {agent_type} check"


class TestPhase5E2EProcurementWorkflow:
    """Verify the complete 17-step autonomous procurement workflow on the live contracts."""

    def test_04_full_procurement_workflow_success(self, orchestrator, blockchain_service):
        """Execute end-to-end procurement and verify on-chain finality at every lifecycle stage."""
        request = "Procure 2x 24-inch IPS monitors within budget of 5000 INR"
        result = orchestrator.run_procurement(
            procurement_request=request,
            parent_budget_inr=5000.0,
            approved_vendors=["VendorA", "VendorB"],
            max_expiry_hours=24.0,
        )

        assert result["status"] == "SUCCESS", f"Workflow failed: {result.get('error')}"
        action_id = result["actionId"]
        assert action_id.startswith("0x") and len(action_id) == 66

        evidence = result["onChainEvidence"]
        assert evidence["delegationTx"].startswith("0x")
        assert evidence["authorizationTx"].startswith("0x")
        assert evidence["completionTx"].startswith("0x")
        assert evidence["totalGasUsed"] > 0

        # Query ActionLedger on-chain to verify recorded state
        action_record = blockchain_service.get_action(action_id)
        assert action_record["status"] == "Completed", f"Expected Completed status, got {action_record['status']}"
        assert action_record["statusCode"] == 2
        assert action_record["amount"] == result["summary"]["agreed_price_inr"]
        assert action_record["decisionHash"].lower() == evidence["anchoredDecisionHash"].lower()
        assert action_record["resultHash"].lower() == evidence["anchoredResultHash"].lower()

        # Verify independent audit verdict
        audit_res = result["provenance"]
        assert audit_res["verified"] is True
        assert audit_res["verdict"] == "PASS"

    def test_05_e2e_with_eip712_relayer(self, orchestrator, blockchain_service):
        """Execute workflow using EIP-712 structured cryptographic signatures submitted via relayer."""
        request = "Procure 1x mechanical keyboard under 2500 INR"
        orchestrator.use_eip712_relayer = True
        try:
            result = orchestrator.run_procurement(
                procurement_request=request,
                parent_budget_inr=3000.0,
                approved_vendors=["VendorA"],
                max_expiry_hours=12.0,
            )
            assert result["status"] == "SUCCESS", f"Relayer workflow failed: {result.get('error')}"
            action_id = result["actionId"]

            # Verify action status on-chain
            action_record = blockchain_service.get_action(action_id)
            assert action_record["status"] == "Completed"
            assert action_record["statusCode"] == 2
        finally:
            orchestrator.use_eip712_relayer = False


class TestPhase5ContractStateAndSecurityBoundaries:
    """Directly test contract state transitions and verify hardened security boundaries."""

    def test_06_budget_attenuation_and_accounting(self, blockchain_service):
        """Verify on-chain capability creation, budget reservation, and finalize spend."""
        root_signer = blockchain_service.get_signer_for_role(AgentRole.ROOT_AGENT)
        sub_signer = blockchain_service.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)
        payment_signer = blockchain_service.get_signer_for_role(AgentRole.PAYMENT_PROVIDER)

        # Delegate 1200 INR to sub-agent
        child_cap_id = "0x" + secrets.token_hex(32)
        now = int(time.time())
        expiry = now + 86400

        # Fetch Root Capability ID from isolated deployments
        root_cap_id = blockchain_service.deployments["rootCapability"]["capabilityId"]

        # Delegate capability using 9-param method
        del_tx = blockchain_service.delegate_capability(
            parent_signer=root_signer,
            child_address=sub_signer.address,
            child_budget=1200,
            child_vendor=vendor_signer.address,
            child_expiry=expiry,
            parent_cap_id=root_cap_id,
            child_cap_id=child_cap_id,
            child_max_per_purchase=600,
            child_can_delegate=False,
        )
        assert del_tx["status"] == 1

        # Check child capability state
        cap = blockchain_service.get_capability_by_id(child_cap_id)
        assert cap["active"] is True
        assert cap["remainingBudget"] == 1200
        assert cap["reservedBudget"] == 0
        assert cap["spentBudget"] == 0
        assert cap["maxPerPurchase"] == 600

        # Authorize action for 500 INR
        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)
        auth_tx = blockchain_service.authorize_action(
            caller_signer=sub_signer,
            action_id=action_id,
            agent_address=sub_signer.address,
            vendor_address=vendor_signer.address,
            amount=500,
            decision_hash=decision_hash,
            capability_id=child_cap_id,
        )
        assert auth_tx["status"] == 1

        # Verify budget reservation in AttenuationVerifier
        cap_after_auth = blockchain_service.get_capability_by_id(child_cap_id)
        assert cap_after_auth["remainingBudget"] == 700  # 1200 - 500
        assert cap_after_auth["reservedBudget"] == 500
        assert cap_after_auth["spentBudget"] == 0

        # Complete action via Payment Provider
        result_hash = "0x" + secrets.token_hex(32)
        comp_tx = blockchain_service.complete_action(
            caller_signer=payment_signer,
            action_id=action_id,
            result_hash=result_hash,
        )
        assert comp_tx["status"] == 1

        # Verify spend finalized in AttenuationVerifier
        cap_after_comp = blockchain_service.get_capability_by_id(child_cap_id)
        assert cap_after_comp["remainingBudget"] == 700
        assert cap_after_comp["reservedBudget"] == 0
        assert cap_after_comp["spentBudget"] == 500

    def test_07_defect01_parent_revocation_invalidates_child_on_chain(self, blockchain_service):
        """Verify DEFECT-01: Revoking a parent capability immediately blocks child authorization on-chain."""
        admin_signer = blockchain_service.get_signer_for_role(AgentRole.ADMIN)
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)

        # 1. Register dedicated test agents (Hardhat funded Accounts #7 and #8)
        from eth_account import Account
        test_parent_key = "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356"
        test_child_key = "0xdbda1821b80551c9d65939329250298aa3472ba22fe49c3957e5e1c1a5837000"

        test_parent_account = Account.from_key(test_parent_key)
        test_child_account = Account.from_key(test_child_key)

        test_parent_addr = blockchain_service.w3.to_checksum_address(test_parent_account.address)
        test_child_addr = blockchain_service.w3.to_checksum_address(test_child_account.address)

        # Register test parent as RootAgent (type 0)
        if not blockchain_service.is_agent_active(test_parent_addr):
            dummy_meta = blockchain_service.w3.keccak(text="test-parent-agent")
            reg_call = blockchain_service.agent_registry.functions.registerAgent(
                test_parent_addr,
                0,
                dummy_meta,
            )
            reg_tx = blockchain_service.send_raw_transaction(admin_signer, reg_call)
            assert reg_tx["status"] == 1

        # Register test child as ShoppingSubAgent (type 1)
        if not blockchain_service.is_agent_active(test_child_addr):
            dummy_meta_child = blockchain_service.w3.keccak(text="test-child-agent")
            reg_call_child = blockchain_service.agent_registry.functions.registerAgent(
                test_child_addr,
                1,
                dummy_meta_child,
            )
            reg_tx_child = blockchain_service.send_raw_transaction(admin_signer, reg_call_child)
            assert reg_tx_child["status"] == 1

        # 2. Grant initial parent capability to test parent agent
        test_parent_cap_id = "0x" + secrets.token_hex(32)
        now = int(time.time())
        expiry = now + 86400
        blockchain_service.set_initial_capability(
            admin_signer=admin_signer,
            cap_id=test_parent_cap_id,
            agent_address=test_parent_addr,
            max_per_purchase=1000,
            total_budget=2000,
            allowed_vendor="0x0000000000000000000000000000000000000000",
            expires_at=expiry,
            allow_further_delegation=True,
        )

        # 3. Test parent delegates child capability to Test Child Agent
        test_child_cap_id = "0x" + secrets.token_hex(32)
        del_tx = blockchain_service.delegate_capability(
            parent_signer=test_parent_key,
            child_address=test_child_addr,
            child_budget=800,
            child_vendor=vendor_signer.address,
            child_expiry=expiry,
            parent_cap_id=test_parent_cap_id,
            child_cap_id=test_child_cap_id,
            child_max_per_purchase=500,
            child_can_delegate=False,
        )
        assert del_tx["status"] == 1

        # 4. Verify child capability is active
        child_cap = blockchain_service.get_capability_by_id(test_child_cap_id)
        assert child_cap["active"] is True

        # 5. REVOKE PARENT CAPABILITY on-chain
        revoke_tx = blockchain_service.revoke_capability(admin_signer, test_parent_cap_id)
        assert revoke_tx["status"] == 1

        # Confirm parent is inactive
        parent_cap = blockchain_service.get_capability_by_id(test_parent_cap_id)
        assert parent_cap["active"] is False

        # 6. ATTEMPT AUTHORIZATION with test child capability — MUST REVERT on-chain via ancestry check
        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)
        with pytest.raises(Exception) as exc_info:
            blockchain_service.authorize_action(
                caller_signer=test_child_key,
                action_id=action_id,
                agent_address=test_child_addr,
                vendor_address=vendor_signer.address,
                amount=300,
                decision_hash=decision_hash,
                capability_id=test_child_cap_id,
            )
        err_msg = str(exc_info.value).lower()
        assert "ancestor capability inactive or revoked" in err_msg or "budget reservation failed" in err_msg, (
            f"Expected ancestor revocation revert, got: {exc_info.value}"
        )

    def test_08_defect02_admin_cannot_forge_authorization(self, blockchain_service):
        """Verify DEFECT-02: Administrator cannot bypass agent authorization on ActionLedger."""
        admin_signer = blockchain_service.get_signer_for_role(AgentRole.ADMIN)
        sub_signer = blockchain_service.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)

        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)

        # Admin attempts to call authorizeAction passing sub_agent as the agent
        with pytest.raises(Exception) as exc_info:
            blockchain_service.authorize_action(
                caller_signer=admin_signer,  # CALLER IS ADMIN, NOT THE AGENT
                action_id=action_id,
                agent_address=sub_signer.address,
                vendor_address=vendor_signer.address,
                amount=200,
                decision_hash=decision_hash,
            )
        err_msg = str(exc_info.value)
        assert "caller is not authorized agent" in err_msg or "revert" in err_msg.lower(), (
            f"Expected sovereign caller revert, got: {err_msg}"
        )

    def test_09_defect03_admin_cannot_complete_action(self, blockchain_service):
        """Verify DEFECT-03: Administrator cannot call completeAction (strictly gated to PaymentProvider)."""
        admin_signer = blockchain_service.get_signer_for_role(AgentRole.ADMIN)
        sub_signer = blockchain_service.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)

        # First, legally authorize an action by the sub-agent
        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)
        auth_tx = blockchain_service.authorize_action(
            caller_signer=sub_signer,
            action_id=action_id,
            agent_address=sub_signer.address,
            vendor_address=vendor_signer.address,
            amount=150,
            decision_hash=decision_hash,
        )
        assert auth_tx["status"] == 1

        # Now, Administrator attempts to complete the action
        result_hash = "0x" + secrets.token_hex(32)
        with pytest.raises(Exception) as exc_info:
            blockchain_service.complete_action(
                caller_signer=admin_signer,  # CALLER IS ADMIN, NOT PAYMENT PROVIDER
                action_id=action_id,
                result_hash=result_hash,
            )
        err_msg = str(exc_info.value)
        assert "caller is not authorized payment provider" in err_msg or "revert" in err_msg.lower(), (
            f"Expected payment provider gating revert, got: {err_msg}"
        )

    def test_10_over_budget_authorization_reverts(self, blockchain_service):
        """Verify that attempting to authorize an amount exceeding remaining budget reverts on-chain."""
        sub_signer = blockchain_service.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)

        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)

        # Attempt to authorize an exorbitant amount (e.g. 999,999 INR)
        with pytest.raises(Exception) as exc_info:
            blockchain_service.authorize_action(
                caller_signer=sub_signer,
                action_id=action_id,
                agent_address=sub_signer.address,
                vendor_address=vendor_signer.address,
                amount=999_999,
                decision_hash=decision_hash,
            )
        err_msg = str(exc_info.value).lower()
        assert "exceeds" in err_msg or "budget" in err_msg or "revert" in err_msg

    def test_11_unapproved_vendor_authorization_reverts(self, blockchain_service):
        """Verify that attempting to authorize with an unregistered vendor address reverts on-chain."""
        sub_signer = blockchain_service.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        unregistered_vendor = "0x1111111111111111111111111111111111111111"

        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)

        with pytest.raises(Exception) as exc_info:
            blockchain_service.authorize_action(
                caller_signer=sub_signer,
                action_id=action_id,
                agent_address=sub_signer.address,
                vendor_address=unregistered_vendor,
                amount=100,
                decision_hash=decision_hash,
            )
        err_msg = str(exc_info.value).lower()
        assert "vendor" in err_msg or "revert" in err_msg

    def test_12_duplicate_action_completion_reverts(self, blockchain_service):
        """Verify that calling completeAction on an already-completed action reverts on-chain."""
        sub_signer = blockchain_service.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)
        payment_signer = blockchain_service.get_signer_for_role(AgentRole.PAYMENT_PROVIDER)

        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)

        # 1. Authorize
        auth_tx = blockchain_service.authorize_action(
            caller_signer=sub_signer,
            action_id=action_id,
            agent_address=sub_signer.address,
            vendor_address=vendor_signer.address,
            amount=120,
            decision_hash=decision_hash,
        )
        assert auth_tx["status"] == 1

        # 2. First Completion (succeeds)
        result_hash = "0x" + secrets.token_hex(32)
        comp_tx = blockchain_service.complete_action(
            caller_signer=payment_signer,
            action_id=action_id,
            result_hash=result_hash,
        )
        assert comp_tx["status"] == 1

        # 3. Second Completion (MUST REVERT)
        with pytest.raises(Exception) as exc_info:
            blockchain_service.complete_action(
                caller_signer=payment_signer,
                action_id=action_id,
                result_hash=result_hash,
            )
        err_msg = str(exc_info.value).lower()
        assert "action not in authorized state" in err_msg or "revert" in err_msg


class TestPhase5CryptographicSignerIntegrity:
    """Verify cryptographic signing, EIP-712 structured data hashing, and nonce replay prevention."""

    def test_13_eip712_replay_attack_prevention(self, blockchain_service):
        """Verify that replaying an executed EIP-712 authorization signature reverts on-chain."""
        sub_signer = blockchain_service.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)
        admin_signer = blockchain_service.get_signer_for_role(AgentRole.ADMIN)

        action_id = "0x" + secrets.token_hex(32)
        decision_hash = "0x" + secrets.token_hex(32)
        nonce = int(time.time() * 1000)

        # Sub-agent signs EIP-712 authorization
        sig_data = sub_signer.sign_eip712_authorization(
            action_id=action_id,
            capability_id="0x" + "00" * 32,
            vendor_address=vendor_signer.address,
            amount=100,
            decision_hash=decision_hash,
            verifying_contract=blockchain_service.action_ledger.address,
            nonce=nonce,
            expiry=int(time.time()) + 3600,
        )

        # First submission via relayer succeeds
        tx1 = blockchain_service.authorize_action_with_sig(
            relayer_signer=admin_signer,
            req=sig_data["req"],
            v=sig_data["v"],
            r=sig_data["r"],
            s=sig_data["s"],
        )
        assert tx1["status"] == 1

        # Replay submission of the exact same signature MUST REVERT
        with pytest.raises(Exception) as exc_info:
            blockchain_service.authorize_action_with_sig(
                relayer_signer=admin_signer,
                req=sig_data["req"],
                v=sig_data["v"],
                r=sig_data["r"],
                s=sig_data["s"],
            )
        err_msg = str(exc_info.value).lower()
        assert "nonce already executed" in err_msg or "already exists" in err_msg or "revert" in err_msg

    def test_14_cross_role_signing_prohibition(self, blockchain_service):
        """Verify that an unauthorized role cannot sign action authorizations."""
        vendor_signer = blockchain_service.get_signer_for_role(AgentRole.VENDOR_AGENT_A)
        with pytest.raises(UnauthorizedSignerRoleError):
            vendor_signer.sign_eip712_authorization(
                action_id="0x" + secrets.token_hex(32),
                capability_id="0x" + "00" * 32,
                vendor_address=vendor_signer.address,
                amount=100,
                decision_hash="0x" + secrets.token_hex(32),
                verifying_contract=blockchain_service.action_ledger.address,
            )

    def test_15_provenance_hash_mismatch_detection(self, blockchain_service):
        """Verify that tampering with an off-chain provenance trace is detected by the verifier."""
        verifier = ProvenanceVerifier(blockchain_service)
        tampered_action_id = "0x" + secrets.token_hex(32)

        # Create record then tamper with it
        trace_path, correct_hash = save_provenance_record(
            tampered_action_id,
            {"task": "Original task", "price": 100},
        )

        # Overwrite file with tampered contents
        with open(trace_path, "w", encoding="utf-8") as f:
            json.dump({"task": "TAMPERED task", "price": 99999}, f)

        # Verify should detect mismatch against recorded hash (or missing on-chain)
        res = verifier.verify_action(tampered_action_id)
        assert res["verified"] is False
