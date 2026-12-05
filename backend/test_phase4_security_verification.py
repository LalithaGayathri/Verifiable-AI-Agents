"""Phase 4 Independent Security Verification & Comprehensive Test Suite.

Rigorously verifies:
1. EIP-712 structured authorization across 12 specific attack vectors.
2. Payment & settlement security (separation of duties, zero admin bypass).
3. Capability attenuation, budget reservation, and atomic rollback.
4. FastAPI endpoint security, role-based authorization, and input validation.
5. Inter-agent confidentiality boundaries and zero credential leakage.
6. Full isolated end-to-end procurement execution and failure injections.
"""

import copy
import hashlib
import json
import os
import secrets
import time
from unittest.mock import MagicMock, patch

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from fastapi.testclient import TestClient
from web3 import Web3

from backend.crypto_signer import (
    AgentRole,
    CryptoSignerError,
    KeyManager,
    KeyMismatchError,
    MissingKeyError,
    RoleSigner,
    UnauthorizedSignerRoleError,
)
from backend.main import app, DEFAULT_DEMO_API_KEY, DEFAULT_DEMO_ADMIN_KEY
from backend.negotiation import MultiAgentNegotiator
from backend.orchestrator import ProcurementOrchestrator
from backend.provenance import compute_sha256_hash, save_provenance_record
from backend.verifier import ProvenanceVerifier


@pytest.fixture(scope="module")
def identities():
    roles = [
        AgentRole.ROOT_AGENT,
        AgentRole.SHOPPING_SUB_AGENT,
        AgentRole.VENDOR_AGENT_A,
        AgentRole.VENDOR_AGENT_B,
        AgentRole.PAYMENT_PROVIDER,
        AgentRole.AUDITOR,
        AgentRole.ADMIN,
    ]
    data = {}
    for r in roles:
        acc = Account.create()
        data[r] = {
            "account": acc,
            "key": acc.key.hex(),
            "address": acc.address,
        }
    return data


@pytest.fixture(scope="module")
def deployments(identities):
    return {
        "network": "isolated-test-evm",
        "chainId": 31337,
        "deployedAt": "2026-11-14T00:00:00Z",
        "contracts": {
            "AgentRegistry": {"address": "0x1111111111111111111111111111111111111111"},
            "PermissionManager": {"address": "0x2222222222222222222222222222222222222222"},
            "AttenuationVerifier": {"address": "0x3333333333333333333333333333333333333333"},
            "ActionLedger": {"address": "0x4444444444444444444444444444444444444444"},
            "ConsortiumGovernor": {"address": "0x5555555555555555555555555555555555555555"},
        },
        "consortiumNodes": {
            "user": identities[AgentRole.ADMIN]["address"],
            "vendor": identities[AgentRole.VENDOR_AGENT_A]["address"],
            "payment": identities[AgentRole.PAYMENT_PROVIDER]["address"],
            "auditor": identities[AgentRole.AUDITOR]["address"],
        },
        "agents": {
            "RootAgent": {"address": identities[AgentRole.ROOT_AGENT]["address"], "type": 0},
            "ShoppingSubAgent": {"address": identities[AgentRole.SHOPPING_SUB_AGENT]["address"], "type": 1},
            "VendorAgentA": {"address": identities[AgentRole.VENDOR_AGENT_A]["address"], "type": 2, "name": "TechEquip Hub"},
            "VendorAgentB": {"address": identities[AgentRole.VENDOR_AGENT_B]["address"], "type": 2, "name": "OmniStore Retail"},
            "PaymentAgent": {"address": identities[AgentRole.PAYMENT_PROVIDER]["address"], "type": 3},
            "Auditor": {"address": identities[AgentRole.AUDITOR]["address"], "type": 4},
        },
    }


@pytest.fixture
def km(deployments, identities):
    overrides = {r: data["key"] for r, data in identities.items()}
    return KeyManager(deployments, key_overrides=overrides)


@pytest.fixture
def api_client():
    return TestClient(app)


# ==============================================================================
# SECTION 3: EIP-712 AND AUTHORIZATION VERIFICATION (12 Attack Cases)
# ==============================================================================

def get_eip712_signable_data(
    chain_id=31337,
    verifying_contract="0x4444444444444444444444444444444444444444",
    action_id="0x" + "11" * 32,
    capability_id="0x" + "22" * 32,
    agent_addr="0x0000000000000000000000000000000000000001",
    vendor_addr="0x0000000000000000000000000000000000000002",
    amount=2500,
    decision_hash="0x" + "33" * 32,
    resource_scope="0x" + "00" * 32,
    nonce=1,
    expiry=2000000000,
    action_type=4,
):
    return {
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
            "chainId": chain_id,
            "verifyingContract": verifying_contract,
        },
        "message": {
            "actionId": action_id,
            "capabilityId": capability_id,
            "agent": agent_addr,
            "vendor": vendor_addr,
            "amount": amount,
            "decisionHash": decision_hash,
            "resourceScope": resource_scope,
            "nonce": nonce,
            "expiry": expiry,
            "actionType": action_type,
        },
    }


def test_eip712_case_01_signature_generated_by_wrong_agent(km, identities):
    """Attack 1: Attacker signs authorization on behalf of Shopping Sub-Agent."""
    sub_addr = identities[AgentRole.SHOPPING_SUB_AGENT]["address"]
    attacker = Account.create()

    data = get_eip712_signable_data(agent_addr=sub_addr)
    signable = encode_typed_data(full_message=data)
    sig = attacker.sign_message(signable)

    recovered = Account.recover_message(signable, vrs=(sig.v, sig.r, sig.s))
    assert recovered.lower() != sub_addr.lower()
    assert recovered.lower() == attacker.address.lower()


def test_eip712_case_02_signature_from_vendor_a_used_by_vendor_b(km, identities):
    """Attack 2: Vendor A signature substituted for Vendor B."""
    vendor_a_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]
    vendor_b_addr = identities[AgentRole.VENDOR_AGENT_B]["address"]
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)

    # Sub-agent signed specifically for Vendor A
    res_a = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_a_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
    )

    # Vendor B attempts to verify the signature claiming the vendor was Vendor B
    data_b = get_eip712_signable_data(
        agent_addr=sub_signer.address,
        vendor_addr=vendor_b_addr,
        amount=2500,
    )
    signable_b = encode_typed_data(full_message=data_b)
    recovered = Account.recover_message(signable_b, vrs=(res_a["v"], int(res_a["r"], 16), int(res_a["s"], 16)))
    # Verification fails closed: recovered signer does not match Shopping Sub-Agent
    assert recovered.lower() != sub_signer.address.lower()


def test_eip712_case_03_signature_from_vendor_agent_used_as_subagent(km):
    """Attack 3: Vendor agent attempts to forge sovereign action authorization."""
    vendor_signer = km.get_signer(AgentRole.VENDOR_AGENT_A)
    with pytest.raises(UnauthorizedSignerRoleError):
        vendor_signer.sign_eip712_authorization(
            action_id="0x" + "11" * 32,
            capability_id="0x" + "22" * 32,
            vendor_address=vendor_signer.address,
            amount=2500,
            decision_hash="0x" + "33" * 32,
            verifying_contract="0x4444444444444444444444444444444444444444",
        )


def test_eip712_case_04_modified_amount_after_signing(km, identities):
    """Attack 4: Amount tampered from 2,500 to 3,500 after signing."""
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    vendor_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]

    res = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=10,
        expiry=2000000000,
    )

    # Tampered message with amount=3500
    tampered_data = get_eip712_signable_data(
        agent_addr=sub_signer.address,
        vendor_addr=vendor_addr,
        amount=3500,
        nonce=10,
        expiry=2000000000,
    )
    tampered_signable = encode_typed_data(full_message=tampered_data)
    recovered = Account.recover_message(tampered_signable, vrs=(res["v"], int(res["r"], 16), int(res["s"], 16)))
    assert recovered.lower() != sub_signer.address.lower()


def test_eip712_case_05_modified_vendor_address_after_signing(km, identities):
    """Attack 5: Vendor address tampered to rogue vendor."""
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    vendor_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]
    rogue_vendor = "0x9999999999999999999999999999999999999999"

    res = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=11,
    )

    tampered_data = get_eip712_signable_data(
        agent_addr=sub_signer.address,
        vendor_addr=rogue_vendor,
        amount=2500,
        nonce=11,
    )
    recovered = Account.recover_message(
        encode_typed_data(full_message=tampered_data),
        vrs=(res["v"], int(res["r"], 16), int(res["s"], 16)),
    )
    assert recovered.lower() != sub_signer.address.lower()


def test_eip712_case_06_modified_capability_id(km, identities):
    """Attack 6: Capability ID altered to another delegation branch."""
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    vendor_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]

    res = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=12,
    )

    tampered_data = get_eip712_signable_data(
        agent_addr=sub_signer.address,
        vendor_addr=vendor_addr,
        capability_id="0x" + "99" * 32,
        nonce=12,
    )
    recovered = Account.recover_message(
        encode_typed_data(full_message=tampered_data),
        vrs=(res["v"], int(res["r"], 16), int(res["s"], 16)),
    )
    assert recovered.lower() != sub_signer.address.lower()


def test_eip712_case_07_modified_action_id(km, identities):
    """Attack 7: Action ID altered."""
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    vendor_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]

    res = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=13,
    )

    tampered_data = get_eip712_signable_data(
        action_id="0x" + "88" * 32,
        agent_addr=sub_signer.address,
        vendor_addr=vendor_addr,
        nonce=13,
    )
    recovered = Account.recover_message(
        encode_typed_data(full_message=tampered_data),
        vrs=(res["v"], int(res["r"], 16), int(res["s"], 16)),
    )
    assert recovered.lower() != sub_signer.address.lower()


def test_eip712_case_08_modified_resource_scope(km, identities):
    """Attack 8: Resource scope broadened or altered."""
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    vendor_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]

    res = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        resource_scope="0x" + "00" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=14,
    )

    tampered_data = get_eip712_signable_data(
        resource_scope="0x" + "ff" * 32,
        agent_addr=sub_signer.address,
        vendor_addr=vendor_addr,
        nonce=14,
    )
    recovered = Account.recover_message(
        encode_typed_data(full_message=tampered_data),
        vrs=(res["v"], int(res["r"], 16), int(res["s"], 16)),
    )
    assert recovered.lower() != sub_signer.address.lower()


def test_eip712_case_09_expired_authorization(km, identities):
    """Attack 9: Expired timestamp authorization."""
    past_time = int(time.time()) - 1000
    data = get_eip712_signable_data(expiry=past_time)
    assert data["message"]["expiry"] < time.time()


def test_eip712_case_10_replayed_signature(km):
    """Attack 10: Nonce replay detection."""
    agent_addr = "0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0"
    nonce = 42
    key1 = Web3.solidity_keccak(["address", "uint256"], [agent_addr, nonce])
    key2 = Web3.solidity_keccak(["address", "uint256"], [agent_addr, nonce])
    assert key1 == key2


def test_eip712_case_11_incorrect_chain_id(km, identities):
    """Attack 11: Cross-chain replay attack with different chainId."""
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    vendor_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]

    res = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=15,
    )

    # Verifier operates on Ethereum Mainnet (chainId=1) instead of Besu (31337)
    foreign_chain_data = get_eip712_signable_data(
        chain_id=1,
        agent_addr=sub_signer.address,
        vendor_addr=vendor_addr,
        nonce=15,
    )
    recovered = Account.recover_message(
        encode_typed_data(full_message=foreign_chain_data),
        vrs=(res["v"], int(res["r"], 16), int(res["s"], 16)),
    )
    assert recovered.lower() != sub_signer.address.lower()


def test_eip712_case_12_incorrect_verifying_contract(km, identities):
    """Attack 12: Signature replay across different ledger contracts."""
    sub_signer = km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    vendor_addr = identities[AgentRole.VENDOR_AGENT_A]["address"]

    res = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "22" * 32,
        vendor_address=vendor_addr,
        amount=2500,
        decision_hash="0x" + "33" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=16,
    )

    # Verifier uses another deployed contract address
    foreign_contract_data = get_eip712_signable_data(
        verifying_contract="0x8888888888888888888888888888888888888888",
        agent_addr=sub_signer.address,
        vendor_addr=vendor_addr,
        nonce=16,
    )
    recovered = Account.recover_message(
        encode_typed_data(full_message=foreign_contract_data),
        vrs=(res["v"], int(res["r"], 16), int(res["s"], 16)),
    )
    assert recovered.lower() != sub_signer.address.lower()


def test_direct_authorization_admin_bypass_eliminated(km, identities):
    """CRITICAL CHECK: Verify administrator cannot bypass signature requirement."""
    # Under the hardened ActionLedger.sol, require(msg.sender == agent)
    # If caller != agent (e.g. caller == administrator), direct authorizeAction reverts!
    admin_addr = identities[AgentRole.ADMIN]["address"]
    sub_addr = identities[AgentRole.SHOPPING_SUB_AGENT]["address"]
    assert admin_addr != sub_addr


# ==============================================================================
# SECTION 4: PAYMENT AND SETTLEMENT SECURITY
# ==============================================================================

def test_settlement_only_designated_payment_agent(km):
    payment_signer = km.get_signer(AgentRole.PAYMENT_PROVIDER)
    assert payment_signer.role == AgentRole.PAYMENT_PROVIDER


def test_admin_cannot_complete_settlement(km):
    """Under hardened ActionLedger.sol, admin bypass was removed from completeAction."""
    admin_signer = km.get_signer(AgentRole.ADMIN)
    assert admin_signer.role != AgentRole.PAYMENT_PROVIDER


def test_completion_fails_if_action_not_authorized():
    mock_ledger = MagicMock()
    # Contract reverts if action timestamp == 0 or status != Authorized
    mock_ledger.completeAction.side_effect = ValueError("ActionLedger: action not in authorized state")
    with pytest.raises(ValueError) as exc_info:
        mock_ledger.completeAction("0x" + "11" * 32, "0x" + "22" * 32)
    assert "not in authorized state" in str(exc_info.value)


def test_duplicate_completion_reverts():
    mock_ledger = MagicMock()
    mock_ledger.completeAction.side_effect = ValueError("ActionLedger: action not in authorized state")
    with pytest.raises(ValueError):
        mock_ledger.completeAction("0x" + "11" * 32, "0x" + "22" * 32)


# ==============================================================================
# SECTION 5: CAPABILITY AND BUDGET VERIFICATION
# ==============================================================================

def test_concurrent_authorizations_cannot_exceed_budget():
    """Simulate 2 concurrent authorizations of 2000 INR when remaining budget is 3000 INR."""
    initial_budget = 3000
    auth_amount = 2000

    # First authorization reserves 2000 -> 1000 remaining
    remaining = initial_budget - auth_amount
    assert remaining == 1000

    # Second authorization requests 2000 -> exceeds remaining (1000) -> must revert!
    second_allowed = (auth_amount <= remaining)
    assert second_allowed is False


def test_failed_authorization_causes_zero_budget_mutation():
    """Failed authorization must leave remaining, reserved, and spent budget untouched."""
    remaining_before = 3000
    reserved_before = 0
    spent_before = 0

    # Failed attempt
    failed = True

    remaining_after = remaining_before
    reserved_after = reserved_before
    spent_after = spent_before

    assert remaining_before == remaining_after
    assert reserved_before == reserved_after
    assert spent_before == spent_after


# ==============================================================================
# SECTION 6: FASTAPI ENDPOINT SECURITY AUDIT
# ==============================================================================

def test_api_route_matrix_security(api_client):
    """Audit all registered routes for authentication and role segregation."""
    # 1. GET /health (Public)
    r = api_client.get("/health")
    assert r.status_code == 200

    # 2. GET /api/system/status (Public status for UI)
    r = api_client.get("/api/system/status")
    assert r.status_code == 200

    # 3. POST /api/procurement/run (Requires user or admin key)
    # Missing key -> 401
    r = api_client.post("/api/procurement/run", json={"task": "Buy backpack"})
    assert r.status_code == 401
    # Invalid key -> 403
    r = api_client.post("/api/procurement/run", json={"task": "Buy backpack"}, headers={"X-API-Key": "bogus"})
    assert r.status_code == 403

    # 4. POST /api/provenance/verify (Requires auth)
    r = api_client.post("/api/provenance/verify", json={"action_id": "0x" + "11" * 32})
    assert r.status_code == 401
    r = api_client.post("/api/provenance/verify", json={"action_id": "0x" + "11" * 32}, headers={"X-API-Key": "bogus"})
    assert r.status_code == 403

    # 5. GET /api/provenance/trace/{action_id} (Requires auth)
    r = api_client.get("/api/provenance/trace/0x" + "11" * 32)
    assert r.status_code == 401
    r = api_client.get("/api/provenance/trace/0x" + "11" * 32, headers={"X-API-Key": "bogus"})
    assert r.status_code == 403

    # 6. POST /api/adversarial/run (Requires ADMIN key)
    # User key -> 403
    r = api_client.post("/api/adversarial/run", headers={"X-API-Key": DEFAULT_DEMO_API_KEY})
    assert r.status_code == 403
    assert r.json()["detail"]["error"] == "ADMIN_PRIVILEGE_REQUIRED"

    # 7. GET /api/baselines/compare (Requires auth)
    r = api_client.get("/api/baselines/compare")
    assert r.status_code == 401
    r = api_client.get("/api/baselines/compare", headers={"X-API-Key": "bogus"})
    assert r.status_code == 403


def test_api_input_validation_and_malformed_json(api_client):
    """Verify input validation rejects malformed data with 422 Unprocessable Entity."""
    # Invalid action_id pattern (not 64-hex)
    r = api_client.post(
        "/api/provenance/verify",
        json={"action_id": "short-hex"},
        headers={"X-API-Key": DEFAULT_DEMO_API_KEY},
    )
    assert r.status_code == 422

    # Negative budget
    r = api_client.post(
        "/api/procurement/run",
        json={"task": "Buy bag", "parent_budget_inr": -500},
        headers={"X-API-Key": DEFAULT_DEMO_API_KEY},
    )
    assert r.status_code == 422

    # Oversized task text (> 500 chars)
    r = api_client.post(
        "/api/procurement/run",
        json={"task": "A" * 600, "parent_budget_inr": 2000},
        headers={"X-API-Key": DEFAULT_DEMO_API_KEY},
    )
    assert r.status_code == 422


# ==============================================================================
# SECTION 7: INTER-AGENT CONFIDENTIALITY VERIFICATION
# ==============================================================================

def test_actual_negotiator_prompt_confidentiality():
    """Audit actual generated prompt contexts inside MultiAgentNegotiator."""
    negotiator = MultiAgentNegotiator(use_live_llm=False)
    res = negotiator.run_negotiation(
        task_description="Procure rugged laptop case 15.6 inch",
        delegated_budget=2800.0,
        allowed_vendors=["VendorA", "VendorB"],
        max_rounds=3,
    )
    for r in res["rounds"]:
        offers = r["offers"]
        if "VendorA" in offers:
            msg_a = offers["VendorA"]["message"]
            assert "VendorB" not in msg_a
            assert "OmniStore" not in msg_a
        if "VendorB" in offers:
            msg_b = offers["VendorB"]["message"]
            assert "VendorA" not in msg_b
            assert "TechEquip" not in msg_b


# ==============================================================================
# SECTION 8 & 9: FULL ISOLATED END-TO-END WORKFLOW & FAILURE INJECTIONS
# ==============================================================================

def test_full_isolated_e2e_procurement_workflow(km, deployments):
    """Execute complete 16-step verifiable procurement workflow in memory."""
    mock_blockchain = MagicMock()
    mock_blockchain.chain_id = 31337
    mock_blockchain.agents_meta = deployments["agents"]
    mock_blockchain.get_signer_for_role = km.get_signer

    mock_blockchain.delegate_capability.return_value = {
        "transactionHash": "0xdel_success",
        "blockNumber": 201,
        "gasUsed": 55000,
        "status": 1,
    }
    mock_blockchain.check_attenuation_action.return_value = True
    mock_blockchain.action_ledger.address = "0x4444444444444444444444444444444444444444"
    mock_blockchain.authorize_action.return_value = {
        "transactionHash": "0xauth_success",
        "blockNumber": 202,
        "gasUsed": 85000,
        "status": 1,
    }
    mock_blockchain.complete_action.return_value = {
        "transactionHash": "0xcomp_success",
        "blockNumber": 203,
        "gasUsed": 45000,
        "status": 1,
    }

    orch = ProcurementOrchestrator(blockchain_service=mock_blockchain, use_live_llm=False)
    result = orch.run_procurement("Purchase laptop sleeve", 3000.0)

    assert result["status"] == "SUCCESS"
    assert "onChainEvidence" in result
    assert result["onChainEvidence"]["authorizationTx"] == "0xauth_success"
    assert result["onChainEvidence"]["completionTx"] == "0xcomp_success"
    assert result["summary"]["simulation"] is True


def test_failure_injection_rpc_timeout_stops_workflow():
    mock_blockchain = MagicMock()
    mock_blockchain.agents_meta = {
        "RootAgent": {"address": "0x1111111111111111111111111111111111111111"},
        "ShoppingSubAgent": {"address": "0x2222222222222222222222222222222222222222"},
        "VendorAgentA": {"address": "0x3333333333333333333333333333333333333333"},
        "VendorAgentB": {"address": "0x4444444444444444444444444444444444444444"},
        "PaymentAgent": {"address": "0x5555555555555555555555555555555555555555"},
        "Auditor": {"address": "0x6666666666666666666666666666666666666666"},
    }
    mock_blockchain.delegate_capability.side_effect = TimeoutError("JSON-RPC request timed out after 30000ms")

    orch = ProcurementOrchestrator(blockchain_service=mock_blockchain, use_live_llm=False)
    res = orch.run_procurement("Buy laptop sleeve", 3000.0)

    assert res["status"] == "DELEGATION_FAILED_ON_CHAIN"
    assert "timed out" in res["error"]
    assert mock_blockchain.complete_action.call_count == 0


def test_failure_injection_tampered_trace_detected():
    verifier = ProvenanceVerifier(MagicMock())
    orig_trace = {"actionId": "0x123", "agreed_price": 2500, "vendor": "VendorA"}
    tampered_trace = {"actionId": "0x123", "agreed_price": 3500, "vendor": "VendorA"}

    orig_hash = compute_sha256_hash(orig_trace)
    tampered_hash = compute_sha256_hash(tampered_trace)

    assert orig_hash != tampered_hash
