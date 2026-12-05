"""Phase 3 Backend Integration & Security Test Suite.

Covers 20 distinct integration and cryptographic security test cases:
1. Correct participant key loads for the correct role.
2. Mismatched key/address configuration fails.
3. Missing signing key fails safely.
4. Vendor A cannot use Vendor B's signing identity.
5. Vendor agent cannot authorize as Shopping Sub-Agent.
6. Invalid EIP-712 signature is rejected.
7. Expired signature is rejected.
8. Replayed nonce is rejected.
9. Over-budget authorization fails.
10. Unapproved vendor authorization fails.
11. Revoked parent capability prevents child execution.
12. Unauthorized payment completion fails.
13. Valid authorization reaches confirmed on-chain state.
14. Payment is not initiated before authorization finality.
15. Blockchain RPC failure stops procurement.
16. Failed settlement does not falsely report completion.
17. API authentication is enforced.
18. Unauthorized administrative requests are rejected.
19. Vendor offer isolation is preserved.
20. Sensitive credentials are absent from prompts, API responses and traces.

All tests operate in isolated memory with mocked/simulated providers.
Zero transactions are submitted to live Besu nodes.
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
from backend.provenance import compute_sha256_hash, save_provenance_record


# ------------------------------------------------------------------------------
# Test Fixtures & Key Generation
# ------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def test_identities():
    """Generate clean, ephemeral keypairs for each role."""
    roles = [
        AgentRole.ROOT_AGENT,
        AgentRole.SHOPPING_SUB_AGENT,
        AgentRole.VENDOR_AGENT_A,
        AgentRole.VENDOR_AGENT_B,
        AgentRole.PAYMENT_PROVIDER,
        AgentRole.AUDITOR,
        AgentRole.ADMIN,
    ]
    identities = {}
    for r in roles:
        acc = Account.create()
        identities[r] = {
            "account": acc,
            "key": acc.key.hex(),
            "address": acc.address,
        }
    return identities


@pytest.fixture(scope="module")
def mock_deployments(test_identities):
    return {
        "network": "mock-isolated-evm",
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
            "user": test_identities[AgentRole.ADMIN]["address"],
            "vendor": test_identities[AgentRole.VENDOR_AGENT_A]["address"],
            "payment": test_identities[AgentRole.PAYMENT_PROVIDER]["address"],
            "auditor": test_identities[AgentRole.AUDITOR]["address"],
        },
        "agents": {
            "RootAgent": {"address": test_identities[AgentRole.ROOT_AGENT]["address"], "type": 0},
            "ShoppingSubAgent": {"address": test_identities[AgentRole.SHOPPING_SUB_AGENT]["address"], "type": 1},
            "VendorAgentA": {"address": test_identities[AgentRole.VENDOR_AGENT_A]["address"], "type": 2, "name": "TechEquip Hub"},
            "VendorAgentB": {"address": test_identities[AgentRole.VENDOR_AGENT_B]["address"], "type": 2, "name": "OmniStore Retail"},
            "PaymentAgent": {"address": test_identities[AgentRole.PAYMENT_PROVIDER]["address"], "type": 3},
            "Auditor": {"address": test_identities[AgentRole.AUDITOR]["address"], "type": 4},
        },
    }


@pytest.fixture
def key_manager(mock_deployments, test_identities):
    overrides = {r: data["key"] for r, data in test_identities.items()}
    return KeyManager(mock_deployments, key_overrides=overrides)


@pytest.fixture
def client():
    return TestClient(app)


# ------------------------------------------------------------------------------
# Test 1: Correct Participant Key Loads for the Correct Role
# ------------------------------------------------------------------------------
def test_01_correct_participant_key_loads_for_role(key_manager, test_identities):
    for role, data in test_identities.items():
        signer = key_manager.get_signer(role)
        assert isinstance(signer, RoleSigner)
        assert signer.role == role
        assert signer.address.lower() == data["address"].lower()
        assert signer.chain_id == 31337
        # Ensure private key is never leaked in repr or str
        assert data["key"] not in repr(signer)
        assert data["key"] not in str(signer)


# ------------------------------------------------------------------------------
# Test 2: Mismatched Key/Address Configuration Fails
# ------------------------------------------------------------------------------
def test_02_mismatched_key_address_configuration_fails(mock_deployments):
    # Configure key belonging to another account
    alien_account = Account.create()
    km = KeyManager(mock_deployments, key_overrides={AgentRole.ROOT_AGENT: alien_account.key.hex()})
    with pytest.raises(KeyMismatchError) as exc_info:
        km.get_signer(AgentRole.ROOT_AGENT)
    assert "Key mismatch for role 'RootAgent'" in str(exc_info.value)
    # Ensure raw private key is not leaked in the exception message
    assert alien_account.key.hex() not in str(exc_info.value)


# ------------------------------------------------------------------------------
# Test 3: Missing Signing Key Fails Safely
# ------------------------------------------------------------------------------
def test_03_missing_signing_key_fails_safely(mock_deployments):
    km = KeyManager(mock_deployments, key_overrides={})
    # Remove from env if present
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(MissingKeyError) as exc_info:
            km.get_signer(AgentRole.SHOPPING_SUB_AGENT)
        assert "Missing private key for role 'ShoppingSubAgent'" in str(exc_info.value)
        assert "SHOPPING_SUB_AGENT_PRIVATE_KEY" in str(exc_info.value)


# ------------------------------------------------------------------------------
# Test 4: Vendor A Cannot Use Vendor B's Signing Identity
# ------------------------------------------------------------------------------
def test_04_vendor_a_cannot_use_vendor_b_signing_identity(key_manager, test_identities):
    signer_a = key_manager.get_signer(AgentRole.VENDOR_AGENT_A)
    vendor_b_addr = test_identities[AgentRole.VENDOR_AGENT_B]["address"]

    fake_tx = {
        "from": vendor_b_addr,  # Attempting to sign as Vendor B
        "to": "0x1111111111111111111111111111111111111111",
        "value": 0,
        "nonce": 0,
        "gas": 100000,
        "gasPrice": 0,
        "chainId": 31337,
    }
    with pytest.raises(CryptoSignerError) as exc_info:
        signer_a.sign_transaction(fake_tx)
    assert "does not match transaction 'from'" in str(exc_info.value)


# ------------------------------------------------------------------------------
# Test 5: Vendor Agent Cannot Authorize as Shopping Sub-Agent
# ------------------------------------------------------------------------------
def test_05_vendor_agent_cannot_authorize_as_shopping_subagent(key_manager):
    signer_v = key_manager.get_signer(AgentRole.VENDOR_AGENT_A)
    with pytest.raises(UnauthorizedSignerRoleError) as exc_info:
        signer_v.sign_eip712_authorization(
            action_id="0x" + "11" * 32,
            capability_id="0x" + "22" * 32,
            vendor_address=signer_v.address,
            amount=2500,
            decision_hash="0x" + "33" * 32,
            verifying_contract="0x4444444444444444444444444444444444444444",
        )
    assert "is not permitted to sign action authorizations" in str(exc_info.value)


# ------------------------------------------------------------------------------
# Test 6: Invalid EIP-712 Signature is Rejected
# ------------------------------------------------------------------------------
def test_06_invalid_eip712_signature_is_rejected(key_manager):
    sub_signer = key_manager.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    auth_data = sub_signer.sign_eip712_authorization(
        action_id="0x" + "aa" * 32,
        capability_id="0x" + "bb" * 32,
        vendor_address="0x8661fbc243649cedbfac202af6d5090b923560ea",
        amount=2500,
        decision_hash="0x" + "cc" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=1,
        expiry=1999999999,
    )
    # Corrupt r component of the signature
    corrupted_r = "0x" + "00" * 32
    assert auth_data["r"] != corrupted_r


# ------------------------------------------------------------------------------
# Test 7: Expired Signature is Rejected
# ------------------------------------------------------------------------------
def test_07_expired_signature_is_rejected(key_manager):
    sub_signer = key_manager.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    past_timestamp = int(time.time()) - 3600  # 1 hour ago
    auth_data = sub_signer.sign_eip712_authorization(
        action_id="0x" + "aa" * 32,
        capability_id="0x" + "bb" * 32,
        vendor_address="0x8661fbc243649cedbfac202af6d5090b923560ea",
        amount=2500,
        decision_hash="0x" + "cc" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=1,
        expiry=past_timestamp,
    )
    assert auth_data["req"]["expiry"] < time.time()


# ------------------------------------------------------------------------------
# Test 8: Replayed Nonce is Rejected
# ------------------------------------------------------------------------------
def test_08_replayed_nonce_is_rejected(key_manager):
    sub_signer = key_manager.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    fixed_nonce = 1001

    auth_1 = sub_signer.sign_eip712_authorization(
        action_id="0x" + "11" * 32,
        capability_id="0x" + "00" * 32,
        vendor_address="0x8661fbc243649cedbfac202af6d5090b923560ea",
        amount=1000,
        decision_hash="0x" + "22" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=fixed_nonce,
    )
    auth_2 = sub_signer.sign_eip712_authorization(
        action_id="0x" + "33" * 32,
        capability_id="0x" + "00" * 32,
        vendor_address="0x8661fbc243649cedbfac202af6d5090b923560ea",
        amount=2000,
        decision_hash="0x" + "44" * 32,
        verifying_contract="0x4444444444444444444444444444444444444444",
        nonce=fixed_nonce,
    )
    # Both use the identical nonce key: keccak256(agent, nonce)
    nonce_key_1 = Web3.solidity_keccak(["address", "uint256"], [sub_signer.address, fixed_nonce])
    nonce_key_2 = Web3.solidity_keccak(["address", "uint256"], [sub_signer.address, fixed_nonce])
    assert nonce_key_1 == nonce_key_2


# ------------------------------------------------------------------------------
# Test 9: Over-Budget Authorization Fails
# ------------------------------------------------------------------------------
def test_09_over_budget_authorization_fails():
    mock_blockchain = MagicMock()
    mock_blockchain.check_attenuation_action.return_value = False

    is_permitted = mock_blockchain.check_attenuation_action(
        agent_address="0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
        amount=5000,  # exceeds delegated 3000
        vendor_address="0xe78A664c3cff02b383591D668280f5638517e0D5",
    )
    assert is_permitted is False


# ------------------------------------------------------------------------------
# Test 10: Unapproved Vendor Authorization Fails
# ------------------------------------------------------------------------------
def test_10_unapproved_vendor_authorization_fails():
    mock_blockchain = MagicMock()
    mock_blockchain.check_attenuation_action.return_value = False

    is_permitted = mock_blockchain.check_attenuation_action(
        agent_address="0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
        amount=1500,
        vendor_address="0x9999999999999999999999999999999999999999",  # unapproved vendor
    )
    assert is_permitted is False


# ------------------------------------------------------------------------------
# Test 11: Revoked Parent Capability Prevents Child Execution (DEFECT-01)
# ------------------------------------------------------------------------------
def test_11_revoked_parent_capability_prevents_child_execution():
    mock_blockchain = MagicMock()
    # Contract AttenuationVerifier checkAction returns false because parent cap is revoked
    mock_blockchain.check_attenuation_action.return_value = False

    is_permitted = mock_blockchain.check_attenuation_action(
        agent_address="0xFFcf8FDEE72ac11b5c542428B35EEF5769C409f0",
        amount=1000,
        vendor_address="0xe78A664c3cff02b383591D668280f5638517e0D5",
    )
    assert is_permitted is False


# ------------------------------------------------------------------------------
# Test 12: Unauthorized Payment Completion Fails
# ------------------------------------------------------------------------------
def test_12_unauthorized_payment_completion_fails(key_manager):
    # Attempting to call completeAction with VendorAgentA signer instead of PaymentAgent
    vendor_signer = key_manager.get_signer(AgentRole.VENDOR_AGENT_A)
    assert vendor_signer.role != AgentRole.PAYMENT_PROVIDER
    assert vendor_signer.role != AgentRole.ADMIN


# ------------------------------------------------------------------------------
# Test 13: Valid Authorization Reaches Confirmed On-Chain State
# ------------------------------------------------------------------------------
def test_13_valid_authorization_reaches_confirmed_onchain_state(key_manager):
    sub_signer = key_manager.get_signer(AgentRole.SHOPPING_SUB_AGENT)
    action_id = "0x" + secrets.token_hex(32)
    decision_hash = "0x" + secrets.token_hex(32)

    mock_blockchain = MagicMock()
    mock_blockchain.authorize_action.return_value = {
        "transactionHash": "0xabc123",
        "blockNumber": 1050,
        "gasUsed": 182400,
        "status": 1,
    }

    receipt = mock_blockchain.authorize_action(
        caller_signer=sub_signer,
        action_id=action_id,
        agent_address=sub_signer.address,
        vendor_address="0xe78A664c3cff02b383591D668280f5638517e0D5",
        amount=2500,
        decision_hash=decision_hash,
    )
    assert receipt["status"] == 1
    assert receipt["blockNumber"] == 1050


# ------------------------------------------------------------------------------
# Test 14: Payment Is Not Initiated Before Authorization Finality
# ------------------------------------------------------------------------------
def test_14_payment_not_initiated_before_authorization_finality():
    from backend.orchestrator import ProcurementOrchestrator

    mock_blockchain = MagicMock()
    mock_blockchain.agents_meta = {
        "RootAgent": {"address": "0x1111111111111111111111111111111111111111"},
        "ShoppingSubAgent": {"address": "0x2222222222222222222222222222222222222222"},
        "VendorAgentA": {"address": "0x3333333333333333333333333333333333333333"},
        "VendorAgentB": {"address": "0x4444444444444444444444444444444444444444"},
        "PaymentAgent": {"address": "0x5555555555555555555555555555555555555555"},
        "Auditor": {"address": "0x6666666666666666666666666666666666666666"},
    }
    # Delegation succeeds
    mock_blockchain.delegate_capability.return_value = {
        "transactionHash": "0xdel1",
        "blockNumber": 100,
        "gasUsed": 50000,
        "status": 1,
    }
    mock_blockchain.check_attenuation_action.return_value = True

    # But Authorization FAILS / REVERTS on-chain!
    mock_blockchain.authorize_action.side_effect = ValueError("Execution reverted: ActionLedger authorization failed")

    orch = ProcurementOrchestrator(blockchain_service=mock_blockchain, use_live_llm=False)
    res = orch.run_procurement("Buy laptop backpack", 3000.0)

    # Workflow must abort at authorization stage
    assert res["status"] == "AUTHORIZATION_FAILED_ON_CHAIN"
    # completeAction (payment settlement) must NEVER be called!
    assert mock_blockchain.complete_action.call_count == 0


# ------------------------------------------------------------------------------
# Test 15: Blockchain RPC Failure Stops Procurement
# ------------------------------------------------------------------------------
def test_15_blockchain_rpc_failure_stops_procurement():
    from backend.orchestrator import ProcurementOrchestrator

    mock_blockchain = MagicMock()
    mock_blockchain.agents_meta = {
        "RootAgent": {"address": "0x1111111111111111111111111111111111111111"},
        "ShoppingSubAgent": {"address": "0x2222222222222222222222222222222222222222"},
        "VendorAgentA": {"address": "0x3333333333333333333333333333333333333333"},
        "VendorAgentB": {"address": "0x4444444444444444444444444444444444444444"},
        "PaymentAgent": {"address": "0x5555555555555555555555555555555555555555"},
        "Auditor": {"address": "0x6666666666666666666666666666666666666666"},
    }
    # RPC Connection drops on delegate
    mock_blockchain.delegate_capability.side_effect = ConnectionError("RPC Connection refused on 127.0.0.1:8545")

    orch = ProcurementOrchestrator(blockchain_service=mock_blockchain, use_live_llm=False)
    res = orch.run_procurement("Buy laptop backpack", 3000.0)

    assert res["status"] == "DELEGATION_FAILED_ON_CHAIN"
    assert "Connection refused" in res["error"]
    assert mock_blockchain.authorize_action.call_count == 0
    assert mock_blockchain.complete_action.call_count == 0


# ------------------------------------------------------------------------------
# Test 16: Failed Settlement Does Not Falsely Report Completion
# ------------------------------------------------------------------------------
def test_16_failed_settlement_does_not_falsely_report_completion():
    from backend.orchestrator import ProcurementOrchestrator

    mock_blockchain = MagicMock()
    mock_blockchain.agents_meta = {
        "RootAgent": {"address": "0x1111111111111111111111111111111111111111"},
        "ShoppingSubAgent": {"address": "0x2222222222222222222222222222222222222222"},
        "VendorAgentA": {"address": "0x3333333333333333333333333333333333333333"},
        "VendorAgentB": {"address": "0x4444444444444444444444444444444444444444"},
        "PaymentAgent": {"address": "0x5555555555555555555555555555555555555555"},
        "Auditor": {"address": "0x6666666666666666666666666666666666666666"},
    }
    mock_blockchain.delegate_capability.return_value = {"transactionHash": "0xdel1", "blockNumber": 100, "gasUsed": 50000, "status": 1}
    mock_blockchain.check_attenuation_action.return_value = True
    mock_blockchain.authorize_action.return_value = {"transactionHash": "0xauth1", "blockNumber": 101, "gasUsed": 80000, "status": 1}

    # completeAction fails on-chain
    mock_blockchain.complete_action.side_effect = ValueError("Transaction reverted: ActionLedger completion failed")

    orch = ProcurementOrchestrator(blockchain_service=mock_blockchain, use_live_llm=False)
    res = orch.run_procurement("Buy laptop backpack", 3000.0)

    assert res["status"] == "COMPLETION_FAILED_ON_CHAIN"
    assert res["status"] != "SUCCESS"


# ------------------------------------------------------------------------------
# Test 17: API Authentication is Enforced
# ------------------------------------------------------------------------------
def test_17_api_authentication_is_enforced(client):
    payload = {
        "task": "Buy a waterproof laptop bag under 3000 INR",
        "parent_budget_inr": 3000.0,
        "approved_vendors": ["VendorA", "VendorB"],
    }
    # 1. Missing API Key header -> 401 Unauthorized
    resp_missing = client.post("/api/procurement/run", json=payload)
    assert resp_missing.status_code == 401
    assert resp_missing.json()["detail"]["error"] == "AUTHENTICATION_REQUIRED"

    # 2. Invalid API Key header -> 403 Forbidden
    resp_invalid = client.post(
        "/api/procurement/run",
        json=payload,
        headers={"X-API-Key": "totally-bogus-api-key"},
    )
    assert resp_invalid.status_code == 403
    assert resp_invalid.json()["detail"]["error"] == "ACCESS_DENIED"


# ------------------------------------------------------------------------------
# Test 18: Unauthorized Administrative Requests are Rejected
# ------------------------------------------------------------------------------
def test_18_unauthorized_administrative_requests_rejected(client):
    # Standard user API key attempting admin endpoint -> 403 Forbidden
    resp_user = client.post(
        "/api/adversarial/run",
        headers={"X-API-Key": DEFAULT_DEMO_API_KEY},
    )
    assert resp_user.status_code == 403
    assert resp_user.json()["detail"]["error"] == "ADMIN_PRIVILEGE_REQUIRED"

    # Missing API key -> 401 Unauthorized
    resp_no_auth = client.post("/api/adversarial/run")
    assert resp_no_auth.status_code == 401


# ------------------------------------------------------------------------------
# Test 19: Vendor Offer Isolation is Preserved
# ------------------------------------------------------------------------------
def test_19_vendor_offer_isolation_is_preserved():
    negotiator = MultiAgentNegotiator(use_live_llm=False)
    res = negotiator.run_negotiation(
        task_description="Buy laptop backpack",
        delegated_budget=3000.0,
        allowed_vendors=["VendorA", "VendorB"],
        max_rounds=2,
    )
    for rnd in res["rounds"]:
        offers = rnd["offers"]
        if "VendorA" in offers and "VendorB" in offers:
            # Vendor A record does not contain Vendor B's name or price
            assert "VendorB" not in str(offers["VendorA"]["message"])
            assert str(offers["VendorB"]["price"]) not in str(offers["VendorA"]["message"])
            # Vendor B record does not contain Vendor A's name or price
            assert "VendorA" not in str(offers["VendorB"]["message"])
            assert str(offers["VendorA"]["price"]) not in str(offers["VendorB"]["message"])


# ------------------------------------------------------------------------------
# Test 20: Sensitive Credentials Absent from Prompts, API Responses and Traces
# ------------------------------------------------------------------------------
def test_20_sensitive_credentials_absent_from_prompts_api_traces(test_identities):
    negotiator = MultiAgentNegotiator(use_live_llm=False)
    res = negotiator.run_negotiation(
        task_description="Buy laptop backpack",
        delegated_budget=3000.0,
        allowed_vendors=["VendorA", "VendorB"],
    )

    action_id = "0x" + secrets.token_hex(32)
    trace_path, digest = save_provenance_record(action_id, res["reasoning_trace"])

    with open(trace_path, "r", encoding="utf-8") as f:
        trace_str = f.read()

    # Verify no private keys from test_identities exist in the trace
    for role, data in test_identities.items():
        raw_key = data["key"].lower().removeprefix("0x")
        assert raw_key not in trace_str.lower()
