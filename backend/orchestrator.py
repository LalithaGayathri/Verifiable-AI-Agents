import hashlib
import json
import logging
import secrets
import time
from enum import Enum
from pathlib import Path
from typing import Any, Callable

try:
    from blockchain import BlockchainService
    from crypto_signer import AgentRole, RoleSigner
    from negotiation import MultiAgentNegotiator, invoke_ollama
    from policy import validate_delegation
    from provenance import compute_sha256_hash, save_provenance_record
    from security import minimize_task_for_subagent, minimize_task_for_vendor, scoped_store
    from verifier import ProvenanceVerifier
except ImportError:
    from backend.blockchain import BlockchainService
    from backend.crypto_signer import AgentRole, RoleSigner
    from backend.negotiation import MultiAgentNegotiator, invoke_ollama
    from backend.policy import validate_delegation
    from backend.provenance import compute_sha256_hash, save_provenance_record
    from backend.security import minimize_task_for_subagent, minimize_task_for_vendor, scoped_store
    from backend.verifier import ProvenanceVerifier

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parent
PROMPTS_DIR = BACKEND_DIR / "prompts"

with open(PROMPTS_DIR / "root_agent.txt", encoding="utf-8") as f:
    ROOT_AGENT_PROMPT = f.read()


class WorkflowState(str, Enum):
    """Explicit workflow states for verifiable autonomous procurement."""
    REQUESTED = "REQUESTED"
    DELEGATED = "DELEGATED"
    AUTHORIZATION_PENDING = "AUTHORIZATION_PENDING"
    AUTHORIZED = "AUTHORIZED"
    SETTLEMENT_PENDING = "SETTLEMENT_PENDING"
    SETTLEMENT_CONFIRMED = "SETTLEMENT_CONFIRMED"
    COMPLETION_PENDING = "COMPLETION_PENDING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"


class SettlementError(Exception):
    """Base settlement error."""
    pass


class SettlementFailedError(SettlementError):
    """Settlement provider returned explicit rejection."""
    pass


class SettlementAmbiguousError(SettlementError):
    """Settlement response is unconfirmed or timed out."""
    pass


class ProcurementOrchestrator:
    """Verifiable multi-agent procurement orchestrator.
    
    Enforces a strict two-phase lifecycle (Authorization -> Simulated Settlement -> Completion)
    with genuine cryptographic signers, EIP-712 typed action commitments, and on-chain
    QBFT consensus finality.
    """

    def __init__(
        self,
        blockchain_service: BlockchainService | None = None,
        model_name: str = "qwen2.5:1.5b",
        use_live_llm: bool = True,
        use_eip712_relayer: bool = False,
    ):
        self.blockchain = blockchain_service or BlockchainService()
        self.model_name = model_name
        self.use_live_llm = use_live_llm
        self.use_eip712_relayer = use_eip712_relayer
        self.negotiator = MultiAgentNegotiator(model_name=model_name, use_live_llm=use_live_llm)
        self.verifier = ProvenanceVerifier(self.blockchain)

        # Agent profiles from deployments
        self.agents = self.blockchain.agents_meta
        self.root_agent = self.agents["RootAgent"]
        self.shopping_agent = self.agents["ShoppingSubAgent"]
        self.vendor_a = self.agents["VendorAgentA"]
        self.vendor_b = self.agents["VendorAgentB"]
        self.payment_agent = self.agents["PaymentAgent"]
        self.auditor_agent = self.agents["Auditor"]

    def run_procurement(
        self,
        procurement_request: str,
        parent_budget_inr: float = 3000.0,
        approved_vendors: list[str] | None = None,
        max_expiry_hours: float = 24.0,
        user_profile: dict[str, Any] | None = None,
        settlement_handler: Callable[[str, int, dict[str, Any]], dict[str, Any]] | None = None,
        vendor_overrides: dict[str, Any] | None = None,
        action_id_override: str | None = None,
        crash_between_auth_and_settlement: bool = False,
        crash_between_settlement_and_completion: bool = False,
    ) -> dict[str, Any]:
        """Execute the complete verifiable autonomous procurement workflow end-to-end."""
        if approved_vendors is None:
            approved_vendors = ["VendorA", "VendorB"]

        timeline = []
        action_id = action_id_override if action_id_override else ("0x" + secrets.token_hex(32))
        start_time = time.time()
        current_state = WorkflowState.REQUESTED

        # Step 1: Root Agent Reasoning & Attenuation Delegation Proposal
        t0 = time.time()
        delegation = None

        if self.use_live_llm:
            try:
                user_prompt = f"""
Procurement request:
{procurement_request}

Trusted authorization limits:
Maximum parent budget: {parent_budget_inr} INR
Approved vendors: {json.dumps(approved_vendors)}
Maximum delegation expiry: {max_expiry_hours} hours

Propose a delegation within these limits.
"""
                delegation = invoke_ollama(ROOT_AGENT_PROMPT, user_prompt, self.model_name)
            except Exception as e:
                logger.warning(f"Root Agent LLM invocation failed or timed out: {e}")
                delegation = None

        if not delegation or not isinstance(delegation, dict) or delegation.get("status") != "proposed":
            # Deterministic fallback delegation
            proposed_budget = min(parent_budget_inr * 0.95, parent_budget_inr - 100)
            delegation = {
                "status": "proposed",
                "child_agent": "ShoppingSubAgent",
                "max_budget_inr": proposed_budget,
                "allowed_vendor": "VendorA" if len(approved_vendors) == 1 else "AllApproved",
                "expiry_hours": min(max_expiry_hours, 24.0),
                "reasoning": f"Delegated INR {proposed_budget} budget (attenuated from parent INR {parent_budget_inr}) for ShoppingSubAgent.",
            }

        # Step 2: Preliminary Policy Validation
        try:
            validate_delegation(
                delegation=delegation,
                parent_budget_inr=parent_budget_inr,
                approved_vendors=approved_vendors + ["AllApproved"],
                max_expiry_hours=max_expiry_hours,
            )
        except ValueError as err:
            return {
                "status": "REJECTED_BY_POLICY",
                "workflow_state": WorkflowState.FAILED.value,
                "error": str(err),
                "actionId": action_id,
                "timeline": timeline,
            }

        child_budget = int(delegation["max_budget_inr"])
        expiry_seconds = int(time.time() + delegation["expiry_hours"] * 3600)
        target_vendor = delegation["allowed_vendor"]
        target_vendor_address = "0x0000000000000000000000000000000000000000"
        if target_vendor == "VendorA":
            target_vendor_address = self.vendor_a["address"]
        elif target_vendor == "VendorB":
            target_vendor_address = self.vendor_b["address"]

        current_state = WorkflowState.DELEGATED
        timeline.append({
            "step": 1,
            "name": "Root Agent Delegation Formulated",
            "actor": "Root Agent",
            "delegation": delegation,
            "workflow_state": current_state.value,
            "latency_ms": int((time.time() - t0) * 1000),
        })

        # Step 3: Grant-Time Attenuation Verification on Blockchain
        t1 = time.time()
        try:
            root_signer = self.blockchain.get_signer_for_role(AgentRole.ROOT_AGENT)
            del_tx = self.blockchain.delegate_capability(
                parent_signer=root_signer,
                child_address=self.shopping_agent["address"],
                child_budget=child_budget,
                child_vendor=target_vendor_address,
                child_expiry=expiry_seconds,
            )
            timeline.append({
                "step": 2,
                "name": "Grant-Time Capability Attenuation Verified & Recorded",
                "actor": "AttenuationVerifier.sol (Besu QBFT)",
                "txHash": del_tx["transactionHash"],
                "blockNumber": del_tx["blockNumber"],
                "gasUsed": del_tx["gasUsed"],
                "workflow_state": current_state.value,
                "latency_ms": int((time.time() - t1) * 1000),
            })
        except Exception as e:
            logger.error(f"On-chain delegation failed: {e}")
            return {
                "status": "DELEGATION_FAILED_ON_CHAIN",
                "workflow_state": WorkflowState.FAILED.value,
                "error": f"On-chain capability delegation failed: {e}",
                "actionId": action_id,
                "timeline": timeline,
            }

        # Step 4: Multi-Agent Negotiation Loop (Confidential Boundaries Preserved)
        t2 = time.time()
        # Task-Data Minimization for Shopping Sub-Agent and Vendors
        delegated_task = minimize_task_for_subagent(
            task=procurement_request,
            allocated_budget=child_budget,
            allowed_vendors=approved_vendors,
            expiry_hours=delegation["expiry_hours"],
            action_id=action_id,
        )
        vendor_inquiry = minimize_task_for_vendor(procurement_request)

        # Register task into scoped data store for role-based access control
        scoped_store.register_task(
            action_id=action_id,
            full_task=procurement_request,
            user_profile=user_profile,
            delegated_task=delegated_task,
        )

        try:
            neg_result = self.negotiator.run_negotiation(
                task_description=vendor_inquiry,
                delegated_budget=child_budget,
                allowed_vendors=approved_vendors,
                max_rounds=3,
                vendor_overrides=vendor_overrides,
            )
        except Exception as e:
            logger.error(f"Negotiation crashed: {e}")
            return {
                "status": "NEGOTIATION_REJECTED",
                "workflow_state": WorkflowState.FAILED.value,
                "reason": f"Agent crashed during negotiation: {e}",
                "actionId": action_id,
                "timeline": timeline,
            }

        if neg_result["status"] != "agreed":
            return {
                "status": "NEGOTIATION_REJECTED",
                "workflow_state": WorkflowState.FAILED.value,
                "reason": neg_result.get("reasoning", "Negotiation failed"),
                "actionId": action_id,
                "timeline": timeline,
                "negotiation": neg_result,
            }

        # Register negotiation offers in scoped store
        scoped_store.register_offers(action_id, neg_result["rounds"])

        agreed_price = int(neg_result["agreed_price"])
        selected_vendor_name = neg_result["selected_vendor"]
        selected_vendor_address = (
            self.vendor_a["address"] if selected_vendor_name == "VendorA" else self.vendor_b["address"]
        )

        timeline.append({
            "step": 3,
            "name": "Multi-Agent Negotiation Completed",
            "actor": "Shopping Sub-Agent & Vendor Agents",
            "selected_vendor": selected_vendor_name,
            "agreed_price": agreed_price,
            "rounds_count": len(neg_result["rounds"]),
            "workflow_state": current_state.value,
            "latency_ms": int((time.time() - t2) * 1000),
        })

        # Step 5: Provenance Trace Serialization & SHA-256 Anchoring
        t3 = time.time()
        provenance_trace = {
            "actionId": action_id,
            "task": procurement_request,
            "parent_budget": parent_budget_inr,
            "root_delegation": delegation,
            "negotiation_rounds": neg_result["rounds"],
            "selected_vendor": selected_vendor_name,
            "selected_vendor_address": selected_vendor_address,
            "agreed_price": agreed_price,
            "timestamp": int(time.time()),
        }
        try:
            trace_path, decision_hash = save_provenance_record(action_id, provenance_trace)
        except Exception as e:
            logger.error(f"Failed to record provenance trace: {e}")
            return {
                "status": "PROVENANCE_STORE_FAILED",
                "workflow_state": WorkflowState.FAILED.value,
                "error": f"Provenance recording failed: {e}",
                "actionId": action_id,
                "timeline": timeline,
            }

        timeline.append({
            "step": 4,
            "name": "Reasoning Trace Serialized & SHA-256 Computed",
            "actor": "Provenance Engine (Off-Chain)",
            "decisionHash": decision_hash,
            "tracePath": str(trace_path),
            "workflow_state": current_state.value,
            "latency_ms": int((time.time() - t3) * 1000),
        })

        # Step 6: Execution-Time Dynamic Scope & Ancestry Validation
        t4 = time.time()
        is_permitted = self.blockchain.check_attenuation_action(
            agent_address=self.shopping_agent["address"],
            amount=agreed_price,
            vendor_address=selected_vendor_address,
        )
        if not is_permitted:
            return {
                "status": "EXECUTION_AUTHORIZATION_DENIED",
                "workflow_state": WorkflowState.FAILED.value,
                "error": "Action exceeds active delegated capability or parent has been revoked/suspended on-chain.",
                "actionId": action_id,
                "timeline": timeline,
            }

        timeline.append({
            "step": 5,
            "name": "Execution-Time Scope & Ancestry Validation Succeeded",
            "actor": "AttenuationVerifier.sol",
            "permitted": True,
            "workflow_state": current_state.value,
            "latency_ms": int((time.time() - t4) * 1000),
        })

        # Step 7: Cryptographic EIP-712 Structured Action Signing
        t5_sign = time.time()
        sub_signer = self.blockchain.get_signer_for_role(AgentRole.SHOPPING_SUB_AGENT)
        eip712_sig = sub_signer.sign_eip712_authorization(
            action_id=action_id,
            capability_id="0x" + "00" * 32,
            vendor_address=selected_vendor_address,
            amount=agreed_price,
            decision_hash=decision_hash,
            verifying_contract=self.blockchain.action_ledger.address,
            nonce=int(time.time() * 1000),
            expiry=expiry_seconds,
        )
        timeline.append({
            "step": 6,
            "name": "EIP-712 Typed Action Cryptographically Signed",
            "actor": "Shopping Sub-Agent Signer",
            "signerAddress": sub_signer.address,
            "signature": eip712_sig["signature"],
            "workflow_state": current_state.value,
            "latency_ms": int((time.time() - t5_sign) * 1000),
        })

        # Step 8: Phase 1 On-Chain Authorization (ActionLedger.authorizeAction)
        t5 = time.time()
        current_state = WorkflowState.AUTHORIZATION_PENDING
        try:
            if self.use_eip712_relayer:
                # Relayer pattern using EIP-712 structured signature
                relayer_signer = self.blockchain.get_signer_for_role(AgentRole.ADMIN)
                auth_tx = self.blockchain.authorize_action_with_sig(
                    relayer_signer=relayer_signer,
                    req=eip712_sig["req"],
                    v=eip712_sig["v"],
                    r=eip712_sig["r"],
                    s=eip712_sig["s"],
                )
            else:
                # Direct authorization signed by Shopping Sub-Agent
                auth_tx = self.blockchain.authorize_action(
                    caller_signer=sub_signer,
                    action_id=action_id,
                    agent_address=self.shopping_agent["address"],
                    vendor_address=selected_vendor_address,
                    amount=agreed_price,
                    decision_hash=decision_hash,
                )

            # Strict verification of blockchain finality
            if not auth_tx or auth_tx.get("status") != 1:
                raise ValueError("Blockchain authorization receipt indicates transaction failure.")

            current_state = WorkflowState.AUTHORIZED
            timeline.append({
                "step": 7,
                "name": "Phase 1: Action Authorization Committed On-Chain",
                "actor": "ActionLedger.sol (QBFT Consensus)",
                "txHash": auth_tx["transactionHash"],
                "blockNumber": auth_tx["blockNumber"],
                "gasUsed": auth_tx["gasUsed"],
                "status": "Authorized",
                "workflow_state": current_state.value,
                "latency_ms": int((time.time() - t5) * 1000),
            })
        except Exception as e:
            logger.error(f"On-chain authorization failed: {e}")
            return {
                "status": "AUTHORIZATION_FAILED_ON_CHAIN",
                "workflow_state": WorkflowState.FAILED.value,
                "error": f"Smart contract authorization rejected: {e}",
                "actionId": action_id,
                "timeline": timeline,
            }

        # Crash injection simulation between authorization and settlement
        if crash_between_auth_and_settlement:
            logger.warning(f"Simulating workflow crash after authorization of {action_id}")
            return {
                "status": "PROCESS_CRASHED_AFTER_AUTHORIZATION",
                "workflow_state": WorkflowState.AUTHORIZED.value,
                "actionId": action_id,
                "authorizationTx": auth_tx["transactionHash"],
                "timeline": timeline,
            }

        # Step 9: Simulated Local Settlement (STRICT GATE: Only reached after finalized authorization)
        t6 = time.time()
        current_state = WorkflowState.SETTLEMENT_PENDING
        try:
            if settlement_handler is not None:
                settlement_receipt = settlement_handler(action_id, agreed_price, auth_tx)
            else:
                settlement_receipt = {
                    "simulation": True,
                    "disclaimer": "Academic simulation only — does not represent actual banking/fiat transfer",
                    "payment_processor": "LocalSettlementService",
                    "payer": self.root_agent["address"],
                    "payee": selected_vendor_address,
                    "amount_inr": agreed_price,
                    "timestamp": int(time.time()),
                    "action_id": action_id,
                    "authorization_tx": auth_tx["transactionHash"],
                }

            if not settlement_receipt or settlement_receipt.get("status") == "FAILED":
                raise SettlementFailedError("Settlement provider rejected payment execution.")

            result_hash = compute_sha256_hash(settlement_receipt)
            scoped_store.register_settlement(action_id, settlement_receipt)
            current_state = WorkflowState.SETTLEMENT_CONFIRMED
        except SettlementAmbiguousError as e:
            logger.error(f"Ambiguous settlement response for action {action_id}: {e}")
            current_state = WorkflowState.RECONCILIATION_REQUIRED
            return {
                "status": "RECONCILIATION_REQUIRED",
                "workflow_state": current_state.value,
                "error": f"Settlement response ambiguous or timed out: {e}. Do not retry non-idempotent payment.",
                "actionId": action_id,
                "timeline": timeline,
            }
        except Exception as e:
            logger.error(f"Settlement failed for action {action_id}: {e}")
            current_state = WorkflowState.FAILED
            return {
                "status": "SETTLEMENT_FAILED",
                "workflow_state": current_state.value,
                "error": f"Settlement operation failed: {e}",
                "actionId": action_id,
                "timeline": timeline,
            }

        timeline.append({
            "step": 8,
            "name": "Local Simulated Settlement Executed",
            "actor": "Payment / Settlement Provider",
            "resultHash": result_hash,
            "workflow_state": current_state.value,
            "latency_ms": int((time.time() - t6) * 1000),
        })

        # Crash injection simulation between settlement and completion recording
        if crash_between_settlement_and_completion:
            logger.warning(f"Simulating workflow crash after settlement of {action_id}")
            current_state = WorkflowState.RECONCILIATION_REQUIRED
            return {
                "status": "PROCESS_CRASHED_AFTER_SETTLEMENT",
                "workflow_state": current_state.value,
                "actionId": action_id,
                "settlement_receipt": settlement_receipt,
                "timeline": timeline,
            }

        # Step 10: Phase 2 On-Chain Completion (ActionLedger.completeAction)
        t7 = time.time()
        current_state = WorkflowState.COMPLETION_PENDING
        try:
            payment_signer = self.blockchain.get_signer_for_role(AgentRole.PAYMENT_PROVIDER)
            comp_tx = self.blockchain.complete_action(
                caller_signer=payment_signer,
                action_id=action_id,
                result_hash=result_hash,
            )

            if not comp_tx or comp_tx.get("status") != 1:
                raise ValueError("Blockchain completion receipt indicates transaction failure.")

            current_state = WorkflowState.COMPLETED
            timeline.append({
                "step": 9,
                "name": "Phase 2: Action Completion Finalized On-Chain",
                "actor": "ActionLedger.sol (QBFT Consensus)",
                "txHash": comp_tx["transactionHash"],
                "blockNumber": comp_tx["blockNumber"],
                "gasUsed": comp_tx["gasUsed"],
                "status": "Completed",
                "workflow_state": current_state.value,
                "latency_ms": int((time.time() - t7) * 1000),
            })
        except Exception as e:
            logger.error(f"On-chain completion failed: {e}")
            current_state = WorkflowState.RECONCILIATION_REQUIRED
            return {
                "status": "COMPLETION_FAILED_ON_CHAIN",
                "workflow_state": current_state.value,
                "error": f"Settlement confirmed but on-chain completion recording failed: {e}",
                "actionId": action_id,
                "settlement_receipt": settlement_receipt,
                "timeline": timeline,
            }

        # Step 11: Independent Audit Verification
        audit_res = self.verifier.verify_action(action_id)
        timeline.append({
            "step": 10,
            "name": "Independent Auditor Provenance Audit",
            "actor": "Independent Auditor Verifier",
            "verdict": audit_res["verdict"],
            "verified": audit_res["verified"],
            "message": audit_res["message"],
            "workflow_state": current_state.value,
        })

        total_elapsed_ms = int((time.time() - start_time) * 1000)

        return {
            "status": "SUCCESS",
            "workflow_state": current_state.value,
            "actionId": action_id,
            "summary": {
                "task": procurement_request,
                "selected_vendor": selected_vendor_name,
                "product_id": neg_result.get("product_id"),
                "agreed_price_inr": agreed_price,
                "parent_budget_inr": parent_budget_inr,
                "delegated_budget_inr": child_budget,
                "savings_inr": parent_budget_inr - agreed_price,
                "simulation": True,
                "settlement_disclaimer": "Ledger completion record reflects simulated settlement execution and does not represent fiat payment proof.",
            },
            "onChainEvidence": {
                "delegationTx": del_tx["transactionHash"],
                "delegationBlock": del_tx["blockNumber"],
                "authorizationTx": auth_tx["transactionHash"],
                "authorizationBlock": auth_tx["blockNumber"],
                "completionTx": comp_tx["transactionHash"],
                "completionBlock": comp_tx["blockNumber"],
                "totalGasUsed": del_tx["gasUsed"] + auth_tx["gasUsed"] + comp_tx["gasUsed"],
                "anchoredDecisionHash": decision_hash,
                "anchoredResultHash": result_hash,
            },
            "provenance": audit_res,
            "negotiation": neg_result,
            "timeline": timeline,
            "totalLatencyMs": total_elapsed_ms,
        }

    def reconcile_workflow(self, action_id: str) -> dict[str, Any]:
        """Inspect and safely reconcile an interrupted workflow without duplicate payments."""
        on_chain_action = self.blockchain.get_action(action_id)
        status_code = on_chain_action["statusCode"]

        if status_code == 2:  # Already Completed
            return {
                "status": "ALREADY_COMPLETED",
                "workflow_state": WorkflowState.COMPLETED.value,
                "actionId": action_id,
                "onChainAction": on_chain_action,
                "reconciled": False,
            }

        if status_code == 1:  # Authorized
            settlement_data = scoped_store.get_settlement(action_id)
            if settlement_data:
                result_hash = compute_sha256_hash(settlement_data)
                payment_signer = self.blockchain.get_signer_for_role(AgentRole.PAYMENT_PROVIDER)
                comp_tx = self.blockchain.complete_action(
                    caller_signer=payment_signer,
                    action_id=action_id,
                    result_hash=result_hash,
                )
                return {
                    "status": "RECONCILED_COMPLETED",
                    "workflow_state": WorkflowState.COMPLETED.value,
                    "actionId": action_id,
                    "completionTx": comp_tx["transactionHash"],
                    "reconciled": True,
                }
            else:
                return {
                    "status": "RECONCILIATION_PENDING_SETTLEMENT",
                    "workflow_state": WorkflowState.AUTHORIZED.value,
                    "actionId": action_id,
                    "reconciled": False,
                    "message": "Action is authorized on-chain but settlement has not occurred. Ready for safe settlement.",
                }

        return {
            "status": "CANNOT_RECONCILE",
            "workflow_state": WorkflowState.FAILED.value,
            "actionId": action_id,
            "reconciled": False,
            "message": f"Action status on-chain is {on_chain_action['status']}; settlement not authorized.",
        }
