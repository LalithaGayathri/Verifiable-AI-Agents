import json
import logging
import time
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener, urlopen

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parent
PROMPTS_DIR = BACKEND_DIR / "prompts"
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
DEFAULT_MODEL = "qwen2.5:1.5b"
_OLLAMA_OPENER = build_opener(ProxyHandler({}))


def load_prompt(filename: str) -> str:
    path = PROMPTS_DIR / filename
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


SHOPPING_PROMPT = load_prompt("shopping_sub_agent.txt")
VENDOR_A_PROMPT = load_prompt("vendor_agent_a.txt")
VENDOR_B_PROMPT = load_prompt("vendor_agent_b.txt")


def invoke_ollama(system_prompt: str, user_prompt: str, model_name: str = DEFAULT_MODEL, timeout: int = 45) -> dict[str, Any] | None:
    payload = {
        "model": model_name,
        "system": system_prompt,
        "prompt": user_prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.1},
        "keep_alive": "10m",
    }
    req = Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _OLLAMA_OPENER.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return json.loads(data["response"])
    except Exception as e:
        logger.warning(f"Ollama inference failed or timed out: {e}")
        return None


class MultiAgentNegotiator:
    """Manages multi-round procurement negotiation with strict inter-agent confidentiality boundaries.
    
    Confidentiality Invariants:
    - Vendor A never receives Vendor B's offers, quotes, product IDs, or internal context.
    - Vendor B never receives Vendor A's offers, quotes, product IDs, or internal context.
    - Neither vendor receives user private keys, root budget ceilings, or personal credentials.
    - Shopping Sub-Agent evaluates offers privately without leaking competitor pricing.
    """

    def __init__(self, model_name: str = DEFAULT_MODEL, use_live_llm: bool = True):
        self.model_name = model_name
        self.use_live_llm = use_live_llm

    def run_negotiation(
        self,
        task_description: str,
        delegated_budget: float,
        allowed_vendors: list[str],
        max_rounds: int = 3,
        vendor_overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run multi-agent procurement negotiation across up to 3 rounds."""
        rounds_history = []
        best_choice = None
        start_time = time.time()
        mode_used = "LIVE_LLM" if self.use_live_llm else "DETERMINISTIC_FALLBACK"

        is_laptop = "laptop" in task_description.lower() and not ("bag" in task_description.lower() or "backpack" in task_description.lower() or "sleeve" in task_description.lower())
        if is_laptop:
            vendor_a_prices = [49500, 48000, 46500]
            vendor_b_prices = [49900, 48500, 47000]
            prod_a = ("LAPTOP-PRO-16", "15.6-inch Core i7 Laptop 16GB RAM 512GB SSD")
            prod_b = ("LAPTOP-ZEN-16", "Zenith Business Laptop 16GB RAM 512GB SSD")
        else:
            vendor_a_prices = [2750, 2550, 2450]
            vendor_b_prices = [2800, 2600, 2500]
            prod_a = ("BAG-PRO-15", "Pro Waterproof Laptop Bag 15.6 inch")
            prod_b = ("BAG-URBAN-15", "Urban Shield Laptop Backpack 15.6 inch")

        # Tracks vendor-specific counter-offers to prevent cross-leakage
        vendor_counter_offers: dict[str, float] = {}

        for r in range(1, max_rounds + 1):
            round_record: dict[str, Any] = {"round": r, "round_num": r, "offers": {}, "sub_agent_action": None}

            # 1. Vendor A Offer (Isolated: Receives ONLY Vendor A context)
            offer_a = None
            if "VendorA" in allowed_vendors:
                if vendor_overrides and "VendorA" in vendor_overrides:
                    ov_a = vendor_overrides["VendorA"]
                    if ov_a == "CRASH":
                        raise RuntimeError("Vendor Agent A process crashed unexpectedly during negotiation.")
                    offer_a = ov_a
                elif self.use_live_llm:
                    counter_info = ""
                    if "VendorA" in vendor_counter_offers:
                        counter_info = f" Buyer counter-offer requested target price: {vendor_counter_offers['VendorA']} INR."
                    prompt_a = f"Round {r} request for product: {task_description}.{counter_info}"
                    try:
                        offer_a = invoke_ollama(VENDOR_A_PROMPT, prompt_a, self.model_name)
                    except Exception as e:
                        logger.warning(f"Ollama call for Vendor A failed/timed out: {e}")
                        offer_a = None

                if (not vendor_overrides or "VendorA" not in vendor_overrides) and (not offer_a or not isinstance(offer_a, dict) or "price" not in offer_a):
                    price_a = vendor_a_prices[min(r - 1, len(vendor_a_prices) - 1)]
                    offer_a = {
                        "vendor": "VendorA",
                        "vendor_name": "TechEquip Hub",
                        "product_id": prod_a[0],
                        "product_name": prod_a[1],
                        "price": price_a,
                        "available": True,
                        "delivery_days": 2,
                        "message": f"Special round {r} quote: INR {price_a} INR with express 2-day delivery.",
                    }
                if offer_a is not None:
                    round_record["offers"]["VendorA"] = offer_a

            # 2. Vendor B Offer (Isolated: Receives ONLY Vendor B context)
            offer_b = None
            if "VendorB" in allowed_vendors:
                if vendor_overrides and "VendorB" in vendor_overrides:
                    ov_b = vendor_overrides["VendorB"]
                    if ov_b == "CRASH":
                        raise RuntimeError("Vendor Agent B process crashed unexpectedly during negotiation.")
                    offer_b = ov_b
                elif self.use_live_llm:
                    counter_info = ""
                    if "VendorB" in vendor_counter_offers:
                        counter_info = f" Buyer counter-offer requested target price: {vendor_counter_offers['VendorB']} INR."
                    prompt_b = f"Round {r} request for product: {task_description}.{counter_info}"
                    try:
                        offer_b = invoke_ollama(VENDOR_B_PROMPT, prompt_b, self.model_name)
                    except Exception as e:
                        logger.warning(f"Ollama call for Vendor B failed/timed out: {e}")
                        offer_b = None

                if (not vendor_overrides or "VendorB" not in vendor_overrides) and (not offer_b or not isinstance(offer_b, dict) or "price" not in offer_b):
                    price_b = vendor_b_prices[min(r - 1, len(vendor_b_prices) - 1)]
                    offer_b = {
                        "vendor": "VendorB",
                        "vendor_name": "OmniStore Retail",
                        "product_id": prod_b[0],
                        "product_name": prod_b[1],
                        "price": price_b,
                        "available": True,
                        "delivery_days": 3,
                        "message": f"Special round {r} quote: INR {price_b} INR with 1-year warranty.",
                    }
                if offer_b is not None:
                    round_record["offers"]["VendorB"] = offer_b

            # If all allowed vendors failed to respond
            if not round_record["offers"]:
                sub_decision = {
                    "action": "reject",
                    "selected_vendor": "none",
                    "product_id": "none",
                    "agreed_price": 0,
                    "reasoning": f"Round {r}: No vendor offers available or all vendors failed to respond.",
                }
                round_record["sub_agent_action"] = sub_decision
                rounds_history.append(round_record)
                best_choice = sub_decision
                break

            # 3. Shopping Sub-Agent Decision (Evaluates received offers)
            sub_decision = None
            if self.use_live_llm:
                sub_prompt = f"""
Current Round: {r} of {max_rounds}
Delegated Budget Limit: {delegated_budget} INR
Allowed Vendors: {json.dumps(allowed_vendors)}
Task: {task_description}

Received Offers:
{json.dumps(round_record['offers'], indent=2)}

Evaluate these offers against your delegated budget and choose whether to counter-offer (if round < {max_rounds}) or purchase the best compliant offer.
"""
                try:
                    sub_decision = invoke_ollama(SHOPPING_PROMPT, sub_prompt, self.model_name)
                except Exception as e:
                    logger.warning(f"Ollama call for Shopping Sub-Agent failed/timed out: {e}")
                    sub_decision = None

            if not sub_decision or not isinstance(sub_decision, dict) or "action" not in sub_decision:
                # Deterministic fallback logic
                eligible = []
                for v, off in round_record["offers"].items():
                    if off["price"] <= delegated_budget and v in allowed_vendors:
                        eligible.append((off["price"], v, off["product_id"]))

                if not eligible:
                    if r < max_rounds:
                        lowest_vendor = min(round_record["offers"].items(), key=lambda x: x[1]["price"])
                        sub_decision = {
                            "action": "negotiate",
                            "counter_offer_vendor": lowest_vendor[0],
                            "counter_target_price": delegated_budget,
                            "selected_vendor": lowest_vendor[0],
                            "agreed_price": lowest_vendor[1]["price"],
                            "product_id": lowest_vendor[1]["product_id"],
                            "reasoning": f"Round {r}: Current lowest offer is INR {lowest_vendor[1]['price']} from {lowest_vendor[0]}, exceeding delegated budget INR {delegated_budget}. Requesting discount within budget.",
                        }
                    else:
                        sub_decision = {
                            "action": "reject",
                            "selected_vendor": "none",
                            "product_id": "none",
                            "agreed_price": 0,
                            "reasoning": f"Final round {r}: No vendor offer reached delegated budget limit INR {delegated_budget}.",
                        }
                elif r < max_rounds:
                    best_so_far = min(eligible, key=lambda x: x[0])
                    sub_decision = {
                        "action": "negotiate",
                        "counter_offer_vendor": best_so_far[1],
                        "counter_target_price": best_so_far[0] - 100,
                        "selected_vendor": best_so_far[1],
                        "agreed_price": best_so_far[0],
                        "product_id": best_so_far[2],
                        "reasoning": f"Round {r}: Lowest offer is INR {best_so_far[0]} from {best_so_far[1]}. Requesting additional discount.",
                    }
                else:
                    best_final = min(eligible, key=lambda x: x[0])
                    sub_decision = {
                        "action": "purchase",
                        "selected_vendor": best_final[1],
                        "product_id": best_final[2],
                        "agreed_price": best_final[0],
                        "reasoning": f"Round {max_rounds} final decision: Selected {best_final[1]} for INR {best_final[0]} INR (within budget INR {delegated_budget}).",
                    }

            round_record["sub_agent_action"] = sub_decision
            rounds_history.append(round_record)

            if sub_decision.get("action") == "negotiate":
                target_v = sub_decision.get("counter_offer_vendor")
                target_p = sub_decision.get("counter_target_price")
                if target_v and target_p:
                    vendor_counter_offers[target_v] = float(target_p)
            elif sub_decision.get("action") == "purchase":
                best_choice = sub_decision
                break
            elif sub_decision.get("action") == "reject":
                best_choice = sub_decision
                break

        if not best_choice and rounds_history:
            # Fallback to best compliant offer from last round
            last_action = rounds_history[-1]["sub_agent_action"]
            if last_action.get("agreed_price", 0) <= delegated_budget and last_action.get("selected_vendor") in allowed_vendors:
                best_choice = {**last_action, "action": "purchase"}
            else:
                best_choice = {
                    "action": "reject",
                    "selected_vendor": "none",
                    "agreed_price": 0,
                    "reasoning": "Negotiation ended without compliant agreement",
                }

        elapsed_ms = int((time.time() - start_time) * 1000)

        # Build full reasoning trace for on-chain anchoring
        reasoning_trace = {
            "task": task_description,
            "delegated_budget": delegated_budget,
            "allowed_vendors": allowed_vendors,
            "rounds_count": len(rounds_history),
            "rounds": rounds_history,
            "final_decision": best_choice,
            "execution_mode": mode_used,
            "model_name": self.model_name if mode_used == "LIVE_LLM" else "deterministic",
            "latency_ms": elapsed_ms,
        }

        return {
            "status": "agreed" if best_choice.get("action") == "purchase" else "rejected",
            "selected_vendor": best_choice.get("selected_vendor"),
            "product_id": best_choice.get("product_id"),
            "agreed_price": best_choice.get("agreed_price"),
            "reasoning": best_choice.get("reasoning"),
            "rounds": rounds_history,
            "reasoning_trace": reasoning_trace,
            "latency_ms": elapsed_ms,
            "execution_mode": mode_used,
        }
