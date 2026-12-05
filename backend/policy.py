
from typing import Any


class FormalCapability:
    """Formal Python representation of an on-chain Capability.
    
    Adheres strictly to the 17-dimensional capability schema.
    """
    def __init__(
        self,
        capability_id: str,
        agent: str,
        parent_capability_id: str,
        allowed_actions: int,
        max_per_purchase: int,
        total_allocation: int,
        remaining_budget: int,
        reserved_budget: int,
        spent_budget: int,
        approved_vendors: str,
        resource_scope: str,
        valid_from: int,
        expires_at: int,
        delegation_depth: int,
        max_delegation_depth: int,
        allow_further_delegation: bool,
        revoked: bool,
    ):
        self.capability_id = capability_id
        self.agent = agent
        self.parent_capability_id = parent_capability_id
        self.allowed_actions = allowed_actions
        self.max_per_purchase = max_per_purchase
        self.total_allocation = total_allocation
        self.remaining_budget = remaining_budget
        self.reserved_budget = reserved_budget
        self.spent_budget = spent_budget
        self.approved_vendors = approved_vendors
        self.resource_scope = resource_scope
        self.valid_from = valid_from
        self.expires_at = expires_at
        self.delegation_depth = delegation_depth
        self.max_delegation_depth = max_delegation_depth
        self.allow_further_delegation = allow_further_delegation
        self.revoked = revoked

    def to_dict(self) -> dict[str, Any]:
        return {
            "capabilityId": self.capability_id,
            "agent": self.agent,
            "parentCapabilityId": self.parent_capability_id,
            "allowedActions": self.allowed_actions,
            "maxPerPurchase": self.max_per_purchase,
            "totalAllocation": self.total_allocation,
            "remainingBudget": self.remaining_budget,
            "reservedBudget": self.reserved_budget,
            "spentBudget": self.spent_budget,
            "approvedVendors": self.approved_vendors,
            "resourceScope": self.resource_scope,
            "validFrom": self.valid_from,
            "expiresAt": self.expires_at,
            "delegationDepth": self.delegation_depth,
            "maxDelegationDepth": self.max_delegation_depth,
            "allowFurtherDelegation": self.allow_further_delegation,
            "revoked": self.revoked,
        }

    def verify_accounting_invariant(self) -> bool:
        """Verifies: Remaining + Reserved + Spent == TotalAllocation"""
        return (self.remaining_budget + self.reserved_budget + self.spent_budget) == self.total_allocation


def validate_capability_attenuation(parent: FormalCapability, child: FormalCapability) -> None:
    """Formally verifies that ChildCapability <= ParentCapability across all 9 attenuation dimensions.
    
    Raises ValueError with descriptive reason if any monotonic attenuation rule is violated.
    """
    # 0. Active and Revocation Status
    if parent.revoked:
        raise ValueError("AttenuationVerifier: parent capability inactive")

    # 1. Action-Type Attenuation: Child.allowedActions ⊆ Parent.allowedActions (Bitmask check)
    if (child.allowed_actions & parent.allowed_actions) != child.allowed_actions:
        raise ValueError("AttenuationVerifier: child allowedActions outside parent scope")

    # 2. Per-Purchase Attenuation: Child.maxPerPurchase <= Parent.maxPerPurchase
    if child.max_per_purchase <= 0:
        raise ValueError("AttenuationVerifier: child maxPerPurchase must be positive")
    if child.max_per_purchase > parent.max_per_purchase:
        raise ValueError("AttenuationVerifier: child maxPerPurchase exceeds parent limit")
    if child.max_per_purchase > child.total_allocation:
        raise ValueError("AttenuationVerifier: child maxPerPurchase exceeds child total budget")

    # 3. Total Allocation Attenuation: Child.totalAllocation <= Parent.remainingBudget
    if child.total_allocation <= 0:
        raise ValueError("AttenuationVerifier: child budget must be > 0")
    if child.total_allocation > parent.remaining_budget:
        raise ValueError("AttenuationVerifier: child budget exceeds parent remaining")

    # 4. Vendor Scope Attenuation: Child.approvedVendors ⊆ Parent.approvedVendors
    # Universal vendor scope is represented by 0x0000000000000000000000000000000000000000
    zero_address = "0x0000000000000000000000000000000000000000"
    if parent.approved_vendors.lower() != zero_address.lower():
        if child.approved_vendors.lower() == zero_address.lower():
            raise ValueError("AttenuationVerifier: child cannot expand restricted vendor to universal")
        if child.approved_vendors.lower() != parent.approved_vendors.lower():
            raise ValueError("AttenuationVerifier: child vendor outside parent scope")

    # 5. Resource Scope Attenuation: Child.resourceScope ⊆ Parent.resourceScope
    # Universal resource scope is represented by 32 zero bytes
    zero_hash = "0x" + "00" * 32
    if parent.resource_scope.lower() != zero_hash.lower():
        if child.resource_scope.lower() == zero_hash.lower():
            raise ValueError("AttenuationVerifier: child cannot expand restricted resource to universal")
        if child.resource_scope.lower() != parent.resource_scope.lower():
            raise ValueError("AttenuationVerifier: child resource scope outside parent")

    # 6. Validity Interval Attenuation: Parent.validFrom <= Child.validFrom and Child.expiresAt <= Parent.expiresAt
    if child.valid_from < parent.valid_from:
        raise ValueError("AttenuationVerifier: child validFrom precedes parent validFrom")
    if child.valid_from >= child.expires_at:
        raise ValueError("AttenuationVerifier: child validity interval invalid (validFrom >= expiresAt)")
    if child.expires_at > parent.expires_at:
        raise ValueError("AttenuationVerifier: child expiry exceeds parent expiry")

    # 7. Delegation Depth Attenuation: Child.depth == Parent.depth + 1 and <= Parent.maxDelegationDepth
    if child.delegation_depth != parent.delegation_depth + 1:
        raise ValueError("AttenuationVerifier: invalid child delegation depth increment")
    if child.delegation_depth > parent.max_delegation_depth:
        raise ValueError("AttenuationVerifier: max delegation depth exceeded")

    # 8. Further Delegation Permission: Child.allowFurtherDelegation => Parent.allowFurtherDelegation
    if not parent.allow_further_delegation and child.allow_further_delegation:
        raise ValueError("AttenuationVerifier: child cannot enable delegation when parent prohibited")

    # 9. Parent-Child Identity & Ancestry
    if child.parent_capability_id.lower() != parent.capability_id.lower():
        raise ValueError("AttenuationVerifier: child does not reference parent capability")


def validate_delegation(
    delegation: dict[str, Any],
    parent_budget_inr: float,
    approved_vendors: list[str],
    max_expiry_hours: float,
) -> None:
    """Raise ValueError if a proposed delegation violates policy."""

    if delegation.get("status") != "proposed":
        raise ValueError("The Root Agent did not propose a delegation.")

    if delegation.get("child_agent") != "ShoppingSubAgent":
        raise ValueError("Unexpected child agent.")

    budget = delegation.get("max_budget_inr")
    if isinstance(budget, bool) or not isinstance(budget, (int, float)):
        raise ValueError("Delegation budget must be numeric.")

    if budget <= 0 or budget > parent_budget_inr:
        raise ValueError("Delegation budget exceeds the permitted budget.")

    vendor = delegation.get("allowed_vendor")
    if not isinstance(vendor, str) or vendor not in approved_vendors:
        raise ValueError("Vendor is not approved.")

    expiry = delegation.get("expiry_hours")
    if isinstance(expiry, bool) or not isinstance(expiry, (int, float)):
        raise ValueError("Delegation expiry must be numeric.")

    if expiry <= 0 or expiry > max_expiry_hours:
        raise ValueError("Delegation expiry is outside the permitted period.")

