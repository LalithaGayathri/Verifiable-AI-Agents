"""
Phase 6C Comprehensive Test Suite:
1. End-to-End Procurement Demonstration on Isolated EVM (10-Step Workflow).
2. Independent Provenance Verification and Tamper Detection.
3. Nine Targeted Security Failure-Condition Verifications.
"""
import copy
import json
import secrets
import sys
import time
from pathlib import Path

# Setup paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.blockchain import BlockchainService
from backend.crypto_signer import AgentRole
from backend.orchestrator import ProcurementOrchestrator
from backend.provenance import compute_sha256_hash, load_provenance_record
from backend.verifier import ProvenanceVerifier

def run_all_tests():
    print("=" * 80)
    print("PHASE 6C: END-TO-END PROCUREMENT & SECURITY VERIFICATION SUITE")
    print("Isolated Network: Hardhat EVM (Port 8598, Chain ID 31337)")
    print("=" * 80)

    results = {
        "end_to_end": None,
        "provenance_verification": None,
        "tamper_detection": None,
        "failure_conditions": {}
    }

    b = BlockchainService(rpc_url="http://127.0.0.1:8598", deployments_file="backend/deployments_isolated.json")
    admin_signer = b.get_signer_for_role(AgentRole.ADMIN)
    root_signer = b.get_signer_for_role(AgentRole.ROOT_AGENT)
    sub_signer = b.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
    payment_signer = b.get_signer_for_role(AgentRole.PAYMENT_PROVIDER)
    sub_addr = b.agents_meta["ShoppingSubAgent"]["address"]
    vendor_a = b.agents_meta["VendorAgentA"]["address"]
    vendor_b = b.agents_meta["VendorAgentB"]["address"]

    # -------------------------------------------------------------------------
    # PART 1: COMPLETE END-TO-END DEMONSTRATION
    # -------------------------------------------------------------------------
    print("\n[PART 1] Executing End-to-End Autonomous Procurement Workflow...")
    prompt = "Purchase one laptop with at least 16 GB RAM and 512 GB SSD, from an approved vendor, within a maximum budget of ₹50,000."
    parent_budget = 50000.0

    # Ensure Root Agent has active budget on chain
    cap_tuple = b.attenuation_verifier.functions.getCapability(root_signer.address).call()
    if cap_tuple[1] < parent_budget or not cap_tuple[4]:
        new_cap_id = "0x" + secrets.token_hex(32)
        b.set_initial_capability(
            admin_signer=admin_signer,
            cap_id=new_cap_id,
            agent_address=root_signer.address,
            max_per_purchase=50000,
            total_budget=1000000,
            allowed_vendor="0x0000000000000000000000000000000000000000",
            expires_at=int(time.time() + 86400 * 30),
        )

    orch = ProcurementOrchestrator(blockchain_service=b, use_live_llm=False)
    e2e_res = orch.run_procurement(prompt, parent_budget_inr=parent_budget)

    assert e2e_res["status"] == "SUCCESS", f"E2E workflow failed: {e2e_res}"
    print(f"  -> Workflow Status: {e2e_res['status']}")
    print(f"  -> Action ID: {e2e_res['actionId']}")
    print(f"  -> Selected Vendor: {e2e_res['summary']['selected_vendor']}")
    print(f"  -> Product ID: {e2e_res['summary']['product_id']}")
    print(f"  -> Agreed Price: ₹{e2e_res['summary']['agreed_price_inr']} (Budget: ₹{parent_budget})")
    print(f"  -> Savings: ₹{e2e_res['summary']['savings_inr']}")
    print(f"  -> Delegation Tx: {e2e_res['onChainEvidence']['delegationTx']} (Block #{e2e_res['onChainEvidence']['delegationBlock']})")
    print(f"  -> Authorization Tx: {e2e_res['onChainEvidence']['authorizationTx']} (Block #{e2e_res['onChainEvidence']['authorizationBlock']})")
    print(f"  -> Completion Tx: {e2e_res['onChainEvidence']['completionTx']} (Block #{e2e_res['onChainEvidence']['completionBlock']})")
    print(f"  -> Anchored Decision Hash: {e2e_res['onChainEvidence']['anchoredDecisionHash']}")
    print(f"  -> Anchored Result Hash: {e2e_res['onChainEvidence']['anchoredResultHash']}")
    print(f"  -> Total Gas Consumed: {e2e_res['onChainEvidence']['totalGasUsed']}")
    results["end_to_end"] = e2e_res

    # -------------------------------------------------------------------------
    # PART 2: PROVENANCE AUDIT & TAMPER DETECTION
    # -------------------------------------------------------------------------
    print("\n[PART 2] Independent Provenance Verification & Tamper Detection...")
    verifier = ProvenanceVerifier(b)
    action_id = e2e_res["actionId"]

    # Clean verification
    clean_verif = verifier.verify_action(action_id)
    assert clean_verif["verdict"] == "PASS", f"Provenance verification failed: {clean_verif}"
    assert clean_verif["verified"] is True
    print(f"  [PASS] Clean trace verification: {clean_verif['message']}")
    results["provenance_verification"] = clean_verif

    # Tamper detection
    tamper_res = verifier.demonstrate_tampering(action_id)
    tampered_verif = tamper_res["tamperedVerification"]
    assert tampered_verif["verdict"] == "FAIL", "Tamper detection failed to flag modified trace!"
    assert tampered_verif["verified"] is False
    print(f"  [PASS] Tamper detection test: {tampered_verif['message']}")
    results["tamper_detection"] = tamper_res

    # -------------------------------------------------------------------------
    # PART 3: NINE TARGETED FAILURE-CONDITION TESTS
    # -------------------------------------------------------------------------
    print("\n[PART 3] Executing 9 Targeted Failure-Condition Verifications...")

    # FAILURE 1: Purchase amount exceeds delegated budget
    # Delegated budget is 47,500. Attempt 60,000
    f1_allowed = b.check_attenuation_action(sub_addr, 60000, vendor_a)
    assert not f1_allowed, "FAILURE 1 FAILED: Over-budget action was erroneously permitted!"
    print("  [PASS] Condition 1: Purchase amount exceeding delegated budget was rejected.")
    results["failure_conditions"]["cond1_over_budget"] = {"passed": True, "reverted_or_denied": True}

    # FAILURE 2: Vendor outside approved vendor scope
    # Create child capability specifically restricted to Vendor A only
    ephemeral_agent2 = b.w3.eth.account.create()
    b.agent_registry.functions.registerAgent(ephemeral_agent2.address, 1, bytes(32)).transact({"from": admin_signer.address})
    b.delegate_capability(
        parent_signer=root_signer,
        child_address=ephemeral_agent2.address,
        child_budget=30000,
        child_vendor=vendor_a,
        child_expiry=int(time.time() + 3600),
    )
    f2_allowed = b.check_attenuation_action(ephemeral_agent2.address, 20000, vendor_b)
    assert not f2_allowed, "FAILURE 2 FAILED: Unapproved vendor purchase was erroneously permitted!"
    print("  [PASS] Condition 2: Action with unapproved vendor was rejected.")
    results["failure_conditions"]["cond2_unapproved_vendor"] = {"passed": True, "reverted_or_denied": True}

    # FAILURE 3: Capability revoked
    ephemeral_agent3 = b.w3.eth.account.create()
    b.agent_registry.functions.registerAgent(ephemeral_agent3.address, 1, bytes(32)).transact({"from": admin_signer.address})
    b.delegate_capability(
        parent_signer=root_signer,
        child_address=ephemeral_agent3.address,
        child_budget=30000,
        child_vendor=vendor_a,
        child_expiry=int(time.time() + 3600),
    )
    cap3_id = b.attenuation_verifier.functions.agentToCapabilityId(ephemeral_agent3.address).call()
    assert b.check_attenuation_action(ephemeral_agent3.address, 10000, vendor_a) is True
    # Revoke capability
    b.attenuation_verifier.functions.revokeCapability(cap3_id).transact({"from": admin_signer.address})
    f3_allowed = b.check_attenuation_action(ephemeral_agent3.address, 10000, vendor_a)
    assert not f3_allowed, "FAILURE 3 FAILED: Revoked capability was erroneously permitted!"
    print("  [PASS] Condition 3: Action with revoked capability was rejected.")
    results["failure_conditions"]["cond3_capability_revoked"] = {"passed": True, "reverted_or_denied": True}

    # FAILURE 4: Capability expired
    ephemeral_agent4 = b.w3.eth.account.create()
    b.agent_registry.functions.registerAgent(ephemeral_agent4.address, 1, bytes(32)).transact({"from": admin_signer.address})
    b.delegate_capability(
        parent_signer=root_signer,
        child_address=ephemeral_agent4.address,
        child_budget=30000,
        child_vendor=vendor_a,
        child_expiry=int(time.time() - 3600), # Expired 1 hour ago
    )
    f4_allowed = b.check_attenuation_action(ephemeral_agent4.address, 10000, vendor_a)
    assert not f4_allowed, "FAILURE 4 FAILED: Expired capability was erroneously permitted!"
    print("  [PASS] Condition 4: Action with expired capability was rejected.")
    results["failure_conditions"]["cond4_capability_expired"] = {"passed": True, "reverted_or_denied": True}

    # FAILURE 5: Invalid authorization signature
    # Delegate a fresh capability of 50000 to ShoppingSubAgent
    b.delegate_capability(
        parent_signer=root_signer,
        child_address=sub_addr,
        child_budget=50000,
        child_vendor=vendor_a,
        child_expiry=int(time.time() + 3600),
    )
    f5_action_id = "0x" + secrets.token_hex(32)
    f5_sig = sub_signer.sign_eip712_authorization(
        action_id=f5_action_id,
        capability_id="0x" + "00" * 32,
        vendor_address=vendor_a,
        amount=25000,
        decision_hash="0x" + secrets.token_hex(32),
        verifying_contract=b.action_ledger.address,
        nonce=int(time.time() * 1000),
        expiry=int(time.time() + 3600),
    )
    bad_v = 28 if f5_sig["v"] == 27 else 27
    f5_caught = False
    try:
        b.authorize_action_with_sig(admin_signer, f5_sig["req"], bad_v, f5_sig["r"], f5_sig["s"])
    except Exception as e:
        f5_caught = True
        f5_error = str(e)
    assert f5_caught, "FAILURE 5 FAILED: Invalid EIP-712 signature was accepted!"
    print("  [PASS] Condition 5: Invalid EIP-712 authorization signature reverted on-chain.")
    results["failure_conditions"]["cond5_invalid_signature"] = {"passed": True, "reverted": True, "error": f5_error[:100]}

    # FAILURE 6: Replayed nonce
    # Authorize legitimately first
    b.authorize_action_with_sig(admin_signer, f5_sig["req"], f5_sig["v"], f5_sig["r"], f5_sig["s"])
    # Attempt replay with exact same request and nonce
    f6_caught = False
    try:
        b.authorize_action_with_sig(admin_signer, f5_sig["req"], f5_sig["v"], f5_sig["r"], f5_sig["s"])
    except Exception as e:
        f6_caught = True
        f6_error = str(e)
    assert f6_caught, "FAILURE 6 FAILED: Replayed nonce transaction was accepted!"
    print("  [PASS] Condition 6: Replayed nonce was rejected on-chain.")
    results["failure_conditions"]["cond6_replayed_nonce"] = {"passed": True, "reverted": True, "error": f6_error[:100]}

    # FAILURE 7: Payment attempted before authorization
    f7_action_id = "0x" + secrets.token_hex(32)
    f7_result_hash = "0x" + secrets.token_hex(32)
    f7_caught = False
    try:
        b.complete_action(caller_signer=payment_signer, action_id=f7_action_id, result_hash=f7_result_hash)
    except Exception as e:
        f7_caught = True
        f7_error = str(e)
    assert f7_caught, "FAILURE 7 FAILED: Settlement completion succeeded on un-authorized action!"
    print("  [PASS] Condition 7: Settlement attempt before authorization reverted on-chain.")
    results["failure_conditions"]["cond7_settlement_before_auth"] = {"passed": True, "reverted": True, "error": f7_error[:100]}

    # FAILURE 8: Unauthorized caller attempts settlement
    f8_action_id = "0x" + secrets.token_hex(32)
    b.authorize_action(
        caller_signer=sub_signer,
        action_id=f8_action_id,
        agent_address=sub_addr,
        vendor_address=vendor_a,
        amount=20000,
        decision_hash="0x" + secrets.token_hex(32),
    )
    f8_caught = False
    try:
        # Caller is sub_signer instead of payment_signer
        b.complete_action(caller_signer=sub_signer, action_id=f8_action_id, result_hash="0x" + secrets.token_hex(32))
    except Exception as e:
        f8_caught = True
        f8_error = str(e)
    assert f8_caught, "FAILURE 8 FAILED: Non-payment-provider completed settlement on-chain!"
    print("  [PASS] Condition 8: Unauthorized caller settlement attempt reverted on-chain.")
    results["failure_conditions"]["cond8_unauthorized_settlement"] = {"passed": True, "reverted": True, "error": f8_error[:100]}

    # FAILURE 9: Provenance trace modified after anchoring
    f9_action_id = e2e_res["actionId"]
    orig_trace = load_provenance_record(f9_action_id)
    tampered_trace = copy.deepcopy(orig_trace)
    tampered_trace["agreed_price"] = 999999
    tampered_trace["unauthorized_modification"] = True
    f9_verif = verifier.verify_action(f9_action_id, tampered_trace=tampered_trace)
    assert f9_verif["verdict"] == "FAIL" and f9_verif["verified"] is False
    print("  [PASS] Condition 9: Modified provenance trace detected and rejected by verifier.")
    results["failure_conditions"]["cond9_trace_modified"] = {
        "passed": True,
        "verdict": f9_verif["verdict"],
        "anchoredHash": f9_verif["anchoredHash"],
        "computedHash": f9_verif["computedHash"],
    }

    # -------------------------------------------------------------------------
    # PART 4: SAVE EXECUTION EVIDENCE
    # -------------------------------------------------------------------------
    evidence_path = PROJECT_ROOT / "contracts" / "scripts" / "phase6c_execution_output.json"
    with open(evidence_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\n[EVIDENCE] Saved complete test and execution results to {evidence_path}")

    print("=" * 80)
    print("ALL PHASE 6C TESTS AND FAILURE-CONDITION CHECKS PASSED (9/9)!")
    print("=" * 80)
    return results

if __name__ == "__main__":
    run_all_tests()
