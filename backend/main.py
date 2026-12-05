import json
import logging
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Security, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.security.api_key import APIKeyHeader
from pydantic import BaseModel, Field

try:
    from adversarial import AdversarialSuite
    from baselines import compare_all_baselines
    from blockchain import BlockchainService
    from crypto_signer import AgentRole, CryptoSignerError, MissingKeyError
    from orchestrator import ProcurementOrchestrator
    from provenance import load_provenance_record
    from security import authenticate_caller, require_roles, scoped_store
    from verifier import ProvenanceVerifier
except ImportError:
    from backend.adversarial import AdversarialSuite
    from backend.baselines import compare_all_baselines
    from backend.blockchain import BlockchainService
    from backend.crypto_signer import AgentRole, CryptoSignerError, MissingKeyError
    from backend.orchestrator import ProcurementOrchestrator
    from backend.provenance import load_provenance_record
    from backend.security import authenticate_caller, require_roles, scoped_store
    from backend.verifier import ProvenanceVerifier

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("verifiable-agents")

BACKEND_DIR = Path(__file__).resolve().parent
STATIC_DIR = BACKEND_DIR / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)

# ------------------------------------------------------------------------------
# API Authentication & Access Control
# ------------------------------------------------------------------------------
DEFAULT_DEMO_API_KEY = "demo-api-key-cs6666"
DEFAULT_DEMO_ADMIN_KEY = "admin-secret-key-cs6666"

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def get_current_api_key(api_key: str | None = Security(API_KEY_HEADER)) -> str:
    """Validate caller API key for standard user and agent operations."""
    authenticate_caller(api_key)
    return api_key


def get_admin_api_key(api_key: str | None = Security(API_KEY_HEADER)) -> str:
    """Validate administrative or consortium auditor privileges."""
    admin_key = os.environ.get("ADMIN_API_KEY", DEFAULT_DEMO_ADMIN_KEY)

    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "ADMIN_AUTHENTICATION_REQUIRED",
                "message": "Missing required 'X-API-Key' header for administrative endpoint.",
            },
        )

    if api_key != admin_key:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "ADMIN_PRIVILEGE_REQUIRED",
                "message": "Caller lacks required administrative or governor credentials.",
            },
        )
    return api_key


# Initialize Core Services
blockchain_service = BlockchainService()
orchestrator = ProcurementOrchestrator(blockchain_service=blockchain_service, use_live_llm=False)
adversarial_suite = AdversarialSuite(orchestrator=orchestrator)
verifier = ProvenanceVerifier(blockchain_service=blockchain_service)

app = FastAPI(
    title="Verifiable AI Agent Framework",
    description="Blockchain-anchored verifiable execution framework with capability attenuation for multi-agent procurement.",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------------------
# Request Input Validation Models
# ------------------------------------------------------------------------------
class ProcurementRequestModel(BaseModel):
    task: str = Field(
        default="Buy a waterproof laptop bag 15.6 inch under ₹3,000 INR from approved vendors within 24 hours",
        min_length=5,
        max_length=500,
    )
    parent_budget_inr: float = Field(default=3000.0, gt=0, le=1_000_000)
    approved_vendors: list[str] = Field(default=["VendorA", "VendorB"], min_length=1, max_length=10)
    max_expiry_hours: float = Field(default=24.0, gt=0, le=720)
    use_live_llm: bool = Field(default=False)
    user_profile: dict[str, Any] | None = Field(default=None)


class VendorOfferSubmissionModel(BaseModel):
    vendor: str
    product_id: str
    price: float
    message: str = ""


class VerificationRequestModel(BaseModel):
    action_id: str = Field(
        ...,
        pattern=r"^(0x)?[0-9a-fA-F]{64}$",
        description="32-byte hexadecimal action identifier",
    )
    demonstrate_tampering: bool = Field(default=False)


# ------------------------------------------------------------------------------
# Endpoints
# ------------------------------------------------------------------------------
@app.get("/health")
def get_health():
    besu_ok = blockchain_service.is_connected()
    chain_id_ok = blockchain_service.verify_chain_id()
    return {
        "status": "healthy" if (besu_ok and chain_id_ok) else "degraded",
        "service": "verifiable-ai-agent-framework",
        "blockchain_connected": besu_ok,
        "chain_id_verified": chain_id_ok,
        "default_model": orchestrator.model_name,
        "auth_enabled": True,
    }


@app.get("/api/system/status")
def get_system_status():
    try:
        status_info = blockchain_service.get_system_status()
    except Exception as e:
        logger.error(f"Error reading system status: {e}")
        status_info = {"network": "Hyperledger Besu (QBFT)", "error": "RPC connection unavailable"}

    # Check Ollama status
    import urllib.request
    ollama_ok = False
    models = []
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/api/tags", headers={"User-Agent": "curl/8.0"})
        with urllib.request.urlopen(req, timeout=2) as resp:
            data = json.loads(resp.read().decode())
            ollama_ok = True
            models = [m["name"] for m in data.get("models", [])]
    except Exception:
        pass

    status_info["ollama"] = {
        "online": ollama_ok,
        "active_model": orchestrator.model_name,
        "available_models": models,
    }
    status_info["agents"] = {
        name: {
            "address": meta["address"],
            "type": meta["type"],
            "active": blockchain_service.is_agent_active(meta["address"]) if blockchain_service.is_connected() else False,
        }
        for name, meta in blockchain_service.agents_meta.items()
    }
    return status_info


@app.post("/api/procurement/run")
def run_procurement(
    req: ProcurementRequestModel,
    api_key: str = Depends(get_current_api_key),
):
    caller_role = authenticate_caller(api_key)
    if caller_role not in (AgentRole.ROOT_AGENT, AgentRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "INSUFFICIENT_ROLE_PERMISSIONS",
                "message": f"Caller role '{caller_role.value}' is not authorized to initiate procurement.",
            },
        )

    try:
        orch = ProcurementOrchestrator(
            blockchain_service=blockchain_service,
            model_name=orchestrator.model_name,
            use_live_llm=req.use_live_llm,
        )
        result = orch.run_procurement(
            procurement_request=req.task,
            parent_budget_inr=req.parent_budget_inr,
            approved_vendors=req.approved_vendors,
            max_expiry_hours=req.max_expiry_hours,
            user_profile=req.user_profile,
        )
        return result
    except MissingKeyError as e:
        logger.error(f"Configuration error during procurement: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": "KEY_CONFIGURATION_ERROR", "message": str(e)},
        )
    except CryptoSignerError as e:
        logger.error(f"Cryptographic signing failure: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "SIGNING_FAILED", "message": str(e)},
        )
    except Exception as e:
        logger.error(f"Procurement execution error: {e}", exc_info=False)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": "PROCUREMENT_EXECUTION_FAILURE", "message": str(e)},
        )


@app.post("/api/procurement/reconcile/{action_id}")
def reconcile_procurement(
    action_id: str,
    api_key: str = Depends(get_current_api_key),
):
    """Reconcile an interrupted or unfinalized procurement workflow."""
    caller_role = authenticate_caller(api_key)
    if caller_role not in (AgentRole.PAYMENT_PROVIDER, AgentRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "INSUFFICIENT_ROLE_PERMISSIONS",
                "message": f"Caller role '{caller_role.value}' is not authorized to reconcile workflows.",
            },
        )
    return orchestrator.reconcile_workflow(action_id)


@app.get("/api/procurement/task/{action_id}")
def get_procurement_task(
    action_id: str,
    caller_role: AgentRole = Depends(authenticate_caller),
):
    """Retrieve procurement task details enforcing role-based data minimization."""
    return scoped_store.get_scoped_task(action_id, caller_role)


@app.get("/api/negotiation/offers/{action_id}")
def get_negotiation_offers(
    action_id: str,
    vendor: str | None = Query(None),
    caller_role: AgentRole = Depends(authenticate_caller),
):
    """Retrieve negotiation offers strictly enforcing vendor isolation."""
    return scoped_store.get_scoped_offers(action_id, caller_role, requested_vendor=vendor)


@app.post("/api/vendor/offer/{action_id}")
def submit_vendor_offer(
    action_id: str,
    req: VendorOfferSubmissionModel,
    caller_role: AgentRole = Depends(require_roles(AgentRole.VENDOR_AGENT_A, AgentRole.VENDOR_AGENT_B)),
):
    """Submit/update vendor offer preventing cross-vendor impersonation."""
    if caller_role == AgentRole.VENDOR_AGENT_A and req.vendor != "VendorA":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "VENDOR_ISOLATION_VIOLATION",
                "message": "Vendor Agent A is forbidden from submitting or altering offers for Vendor B.",
            },
        )
    if caller_role == AgentRole.VENDOR_AGENT_B and req.vendor != "VendorB":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "VENDOR_ISOLATION_VIOLATION",
                "message": "Vendor Agent B is forbidden from submitting or altering offers for Vendor A.",
            },
        )
    return {
        "status": "OFFER_SUBMITTED",
        "actionId": action_id,
        "vendor": req.vendor,
        "productId": req.product_id,
        "price": req.price,
    }


@app.get("/api/settlement/data/{action_id}")
def get_settlement_data(
    action_id: str,
    caller_role: AgentRole = Depends(require_roles(AgentRole.PAYMENT_PROVIDER, AgentRole.ADMIN)),
):
    """Retrieve settlement payment details strictly restricted to Payment Agent and Admin."""
    return scoped_store.get_scoped_settlement(action_id, caller_role)


@app.post("/api/provenance/verify")
def verify_provenance(
    req: VerificationRequestModel,
    api_key: str = Depends(get_current_api_key),
):
    try:
        if req.demonstrate_tampering:
            return verifier.demonstrate_tampering(req.action_id)
        return verifier.verify_action(req.action_id)
    except Exception as e:
        logger.error(f"Verification error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": "VERIFICATION_ERROR", "message": str(e)},
        )


@app.get("/api/provenance/trace/{action_id}")
def get_provenance_trace(
    action_id: str,
    api_key: str = Depends(get_current_api_key),
):
    caller_role = authenticate_caller(api_key)

    # Vendor Agents and Payment Agent have no access to full execution trace
    if caller_role in (AgentRole.VENDOR_AGENT_A, AgentRole.VENDOR_AGENT_B, AgentRole.PAYMENT_PROVIDER):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "TRACE_ACCESS_RESTRICTED",
                "message": f"Role '{caller_role.value}' is not permitted to access execution provenance traces.",
            },
        )

    trace = load_provenance_record(action_id)
    if not trace:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "TRACE_NOT_FOUND", "message": f"No trace found for action ID {action_id}"},
        )

    # Shopping Sub-Agent receives delegated trace subset (stripping private user profile)
    if caller_role == AgentRole.SHOPPING_SUB_AGENT:
        import copy
        filtered_trace = copy.deepcopy(trace)
        if "user_profile" in filtered_trace:
            del filtered_trace["user_profile"]
        return filtered_trace

    return trace


@app.post("/api/adversarial/run")
def run_adversarial_suite(
    attack_id: str | None = Query(None),
    admin_key: str = Depends(get_admin_api_key),
):
    try:
        if attack_id:
            mapping = {
                "ATTACK-01": adversarial_suite.test_unauthorized_purchase,
                "ATTACK-02": adversarial_suite.test_post_execution_tampering,
                "ATTACK-03": adversarial_suite.test_replay_attack,
                "ATTACK-04": adversarial_suite.test_agent_impersonation,
                "ATTACK-05": adversarial_suite.test_revoked_permission_use,
                "ATTACK-06": adversarial_suite.test_privilege_escalation_delegation,
                "ATTACK-07": adversarial_suite.test_prompt_injection,
                "ATTACK-08": adversarial_suite.test_cross_agent_impersonation,
            }
            if attack_id not in mapping:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={"error": "INVALID_ATTACK_ID", "message": f"Unknown attack ID {attack_id}"},
                )
            return [mapping[attack_id]()]
        return adversarial_suite.run_all_attacks()
    except Exception as e:
        logger.error(f"Adversarial execution error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": "ADVERSARIAL_EXECUTION_FAILURE", "message": str(e)},
        )


@app.get("/api/baselines/compare")
def get_baselines_comparison(
    api_key: str = Depends(get_current_api_key),
):
    try:
        return compare_all_baselines(blockchain_service)
    except Exception as e:
        logger.error(f"Baselines comparison error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": "BASELINES_ERROR", "message": str(e)},
        )


# Serve Static UI
from fastapi.staticfiles import StaticFiles
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
def serve_index():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return "<h1>Verifiable AI Agent Backend Live</h1><p>Static index.html not yet built.</p>"
