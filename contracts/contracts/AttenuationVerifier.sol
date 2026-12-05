// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./AgentRegistry.sol";

/**
 * @title IAttenuationVerifier
 * @notice Interface for capability attenuation, delegation, and stateful budget reservation.
 */
interface IAttenuationVerifier {
    struct Capability {
        bytes32 capabilityId;
        address agent;
        address parent;
        uint256 maxPerPurchase;
        uint256 totalBudget;
        uint256 remainingBudget;
        uint256 reservedBudget;
        uint256 spentBudget;
        address allowedVendor;
        bytes32 resourceScope;
        uint256 validFrom;
        uint256 expiresAt;
        uint8 depth;
        bool allowFurtherDelegation;
        bool active;
    }

    function verifyAndReserveBudget(
        bytes32 capabilityId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 resourceScope
    ) external returns (bool);

    function verifyAndReserveBudgetWithAction(
        bytes32 capabilityId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 resourceScope,
        uint8 actionType
    ) external returns (bool);

    function finalizeSpend(bytes32 capabilityId, uint256 amount) external;
    function releaseReservedBudget(bytes32 capabilityId, uint256 amount) external;
    function checkAction(address agent, uint256 amount, address vendor) external view returns (bool);
}

/**
 * @title AttenuationVerifier
 * @notice Enforces Macaroon-style capability attenuation at grant time, stateful
 *         budget reservation at execution time, and recursive ancestry validation.
 *         Guarantees that revocation or suspension of any ancestor capability or
 *         ancestor agent immediately and atomically invalidates all descendant capabilities.
 */
contract AttenuationVerifier is IAttenuationVerifier {
    uint8 public constant MAX_DELEGATION_DEPTH = 1;

    address public administrator;
    address public actionLedger;
    IAgentRegistry public agentRegistry;

    // Action Types Bitmask Constants
    uint8 public constant ACTION_READ = 0x01;
    uint8 public constant ACTION_NEGOTIATE = 0x02;
    uint8 public constant ACTION_PURCHASE = 0x04;
    uint8 public constant DEFAULT_ALL_ACTIONS = 0x07; // 0x01 | 0x02 | 0x04

    mapping(bytes32 => Capability) private capabilities;
    mapping(bytes32 => uint8) public capabilityAllowedActions;
    mapping(address => bytes32) public agentToCapabilityId;
    mapping(bytes32 => bytes32) public parentCapabilityId;

    event CapabilityCreated(
        bytes32 indexed capabilityId,
        address indexed parent,
        address indexed child,
        uint256 maxPerPurchase,
        uint256 totalBudget,
        address allowedVendor,
        bytes32 resourceScope,
        uint256 expiresAt,
        uint8 depth
    );

    event BudgetReserved(
        bytes32 indexed capabilityId,
        address indexed agent,
        uint256 amount,
        uint256 remainingBudget,
        uint256 reservedBudget
    );

    event SpendFinalized(
        bytes32 indexed capabilityId,
        uint256 amount,
        uint256 reservedBudget,
        uint256 spentBudget
    );

    event ReservedBudgetReleased(
        bytes32 indexed capabilityId,
        uint256 amount,
        uint256 remainingBudget,
        uint256 reservedBudget
    );

    event CapabilityRevoked(bytes32 indexed capabilityId, address indexed agent);
    event ActionLedgerSet(address indexed ledger);
    event AgentRegistrySet(address indexed registry);

    modifier onlyAdministrator() {
        require(msg.sender == administrator, "AttenuationVerifier: not administrator");
        _;
    }

    modifier onlyActionLedger() {
        require(msg.sender == actionLedger, "AttenuationVerifier: caller is not ActionLedger");
        _;
    }

    constructor() {
        administrator = msg.sender;
    }

    function setActionLedger(address _ledger) external onlyAdministrator {
        require(_ledger != address(0), "AttenuationVerifier: zero ledger address");
        actionLedger = _ledger;
        emit ActionLedgerSet(_ledger);
    }

    function setAgentRegistry(address _registry) external onlyAdministrator {
        require(_registry != address(0), "AttenuationVerifier: zero registry address");
        agentRegistry = IAgentRegistry(_registry);
        emit AgentRegistrySet(_registry);
    }

    /**
     * @notice Set initial capability for the Root Agent.
     */
    function setInitialCapability(
        bytes32 capId,
        address agent,
        uint256 maxPerPurchase,
        uint256 totalBudget,
        address allowedVendor,
        bytes32 resourceScope,
        uint256 expiresAt,
        bool allowFurtherDelegation
    ) external onlyAdministrator {
        require(agent != address(0), "AttenuationVerifier: zero agent");
        require(totalBudget > 0, "AttenuationVerifier: total budget must be positive");
        require(maxPerPurchase > 0 && maxPerPurchase <= totalBudget, "AttenuationVerifier: invalid maxPerPurchase");
        require(expiresAt > block.timestamp, "AttenuationVerifier: invalid expiry");
        require(capabilities[capId].validFrom == 0, "AttenuationVerifier: capability already exists");

        if (address(agentRegistry) != address(0)) {
            require(
                agentRegistry.isValidAgent(agent, IAgentRegistry.AgentType.RootAgent),
                "AttenuationVerifier: agent not active RootAgent"
            );
        }

        capabilities[capId] = Capability({
            capabilityId: capId,
            agent: agent,
            parent: address(0),
            maxPerPurchase: maxPerPurchase,
            totalBudget: totalBudget,
            remainingBudget: totalBudget,
            reservedBudget: 0,
            spentBudget: 0,
            allowedVendor: allowedVendor,
            resourceScope: resourceScope,
            validFrom: block.timestamp,
            expiresAt: expiresAt,
            depth: 0,
            allowFurtherDelegation: allowFurtherDelegation,
            active: true
        });

        agentToCapabilityId[agent] = capId;
        parentCapabilityId[capId] = bytes32(0);
        capabilityAllowedActions[capId] = DEFAULT_ALL_ACTIONS;

        emit CapabilityCreated(
            capId,
            address(0),
            agent,
            maxPerPurchase,
            totalBudget,
            allowedVendor,
            resourceScope,
            expiresAt,
            0
        );
    }

    /**
     * @notice Delegate authority from parent to child under strict monotonic attenuation.
     *         Atomically decrements parent remainingBudget to eliminate double allocation.
     */
    function delegate(
        bytes32 parentCapId,
        bytes32 childCapId,
        address child,
        uint256 childMaxPerPurchase,
        uint256 childTotalBudget,
        address childVendor,
        bytes32 childResourceScope,
        uint256 childExpiry,
        bool childCanDelegate
    ) external {
        Capability storage parentCap = capabilities[parentCapId];

        require(parentCap.active, "AttenuationVerifier: parent capability inactive");
        require(block.timestamp <= parentCap.expiresAt, "AttenuationVerifier: parent expired");
        require(
            msg.sender == parentCap.agent || msg.sender == administrator,
            "AttenuationVerifier: caller not authorized parent"
        );
        require(parentCap.allowFurtherDelegation, "AttenuationVerifier: parent prohibited delegation");
        require(parentCap.depth < MAX_DELEGATION_DEPTH, "AttenuationVerifier: max delegation depth exceeded");
        require(child != address(0), "AttenuationVerifier: invalid child");
        require(capabilities[childCapId].validFrom == 0, "AttenuationVerifier: child capability exists");

        // Verify with AgentRegistry
        if (address(agentRegistry) != address(0)) {
            require(
                agentRegistry.isValidAgent(parentCap.agent, IAgentRegistry.AgentType.RootAgent),
                "AttenuationVerifier: parent not active RootAgent"
            );
            require(
                agentRegistry.isValidAgent(child, IAgentRegistry.AgentType.ShoppingSubAgent),
                "AttenuationVerifier: child not active ShoppingSubAgent"
            );
        }

        // Monotonic attenuation checks
        require(childTotalBudget > 0, "AttenuationVerifier: child budget must be > 0");
        require(childTotalBudget <= parentCap.remainingBudget, "AttenuationVerifier: child budget exceeds parent remaining");
        require(
            childMaxPerPurchase > 0 && childMaxPerPurchase <= parentCap.maxPerPurchase,
            "AttenuationVerifier: child maxPerPurchase exceeds parent limit"
        );
        require(childMaxPerPurchase <= childTotalBudget, "AttenuationVerifier: child maxPerPurchase exceeds child total budget");
        require(childExpiry > block.timestamp, "AttenuationVerifier: child expiry in past");
        require(childExpiry <= parentCap.expiresAt, "AttenuationVerifier: child expiry exceeds parent expiry");

        if (parentCap.allowedVendor != address(0)) {
            require(
                childVendor == parentCap.allowedVendor,
                "AttenuationVerifier: child vendor outside parent scope"
            );
        }

        if (parentCap.resourceScope != bytes32(0)) {
            require(
                childResourceScope == parentCap.resourceScope,
                "AttenuationVerifier: child resource scope outside parent"
            );
        }

        if (!parentCap.allowFurtherDelegation) {
            require(!childCanDelegate, "AttenuationVerifier: child cannot enable delegation");
        }

        // CRITICAL ATOMIC STATE CHANGE: Decrement parent remaining budget
        parentCap.remainingBudget -= childTotalBudget;

        // Initialize child capability
        capabilities[childCapId] = Capability({
            capabilityId: childCapId,
            agent: child,
            parent: parentCap.agent,
            maxPerPurchase: childMaxPerPurchase,
            totalBudget: childTotalBudget,
            remainingBudget: childTotalBudget,
            reservedBudget: 0,
            spentBudget: 0,
            allowedVendor: childVendor,
            resourceScope: childResourceScope,
            validFrom: block.timestamp,
            expiresAt: childExpiry,
            depth: parentCap.depth + 1,
            allowFurtherDelegation: childCanDelegate,
            active: true
        });

        agentToCapabilityId[child] = childCapId;
        parentCapabilityId[childCapId] = parentCapId;
        capabilityAllowedActions[childCapId] = capabilityAllowedActions[parentCapId] != 0
            ? capabilityAllowedActions[parentCapId]
            : DEFAULT_ALL_ACTIONS;

        emit CapabilityCreated(
            childCapId,
            parentCap.agent,
            child,
            childMaxPerPurchase,
            childTotalBudget,
            childVendor,
            childResourceScope,
            childExpiry,
            parentCap.depth + 1
        );
    }

    /**
     * @notice Delegate authority with explicit action-type bitmask attenuation.
     */
    function delegateWithActions(
        bytes32 parentCapId,
        bytes32 childCapId,
        address child,
        uint256 childMaxPerPurchase,
        uint256 childTotalBudget,
        address childVendor,
        bytes32 childResourceScope,
        uint256 childExpiry,
        bool childCanDelegate,
        uint8 childActions
    ) external {
        Capability storage parentCap = capabilities[parentCapId];

        require(parentCap.active, "AttenuationVerifier: parent capability inactive");
        require(block.timestamp <= parentCap.expiresAt, "AttenuationVerifier: parent expired");
        require(
            msg.sender == parentCap.agent || msg.sender == administrator,
            "AttenuationVerifier: caller not authorized parent"
        );
        require(parentCap.allowFurtherDelegation, "AttenuationVerifier: parent prohibited delegation");
        require(parentCap.depth < MAX_DELEGATION_DEPTH, "AttenuationVerifier: max delegation depth exceeded");
        require(child != address(0), "AttenuationVerifier: invalid child");
        require(capabilities[childCapId].validFrom == 0, "AttenuationVerifier: child capability exists");

        // Action-type validation
        require(childActions != 0, "AttenuationVerifier: child actions cannot be empty");
        require((childActions & ~DEFAULT_ALL_ACTIONS) == 0, "AttenuationVerifier: unsupported action bit");
        uint8 parentActions = capabilityAllowedActions[parentCapId] != 0
            ? capabilityAllowedActions[parentCapId]
            : DEFAULT_ALL_ACTIONS;
        require((childActions & parentActions) == childActions, "AttenuationVerifier: child actions outside parent scope");

        // Verify with AgentRegistry
        if (address(agentRegistry) != address(0)) {
            require(
                agentRegistry.isValidAgent(parentCap.agent, IAgentRegistry.AgentType.RootAgent),
                "AttenuationVerifier: parent not active RootAgent"
            );
            require(
                agentRegistry.isValidAgent(child, IAgentRegistry.AgentType.ShoppingSubAgent),
                "AttenuationVerifier: child not active ShoppingSubAgent"
            );
        }

        // Monotonic attenuation checks
        require(childTotalBudget > 0, "AttenuationVerifier: child budget must be > 0");
        require(childTotalBudget <= parentCap.remainingBudget, "AttenuationVerifier: child budget exceeds parent remaining");
        require(
            childMaxPerPurchase > 0 && childMaxPerPurchase <= parentCap.maxPerPurchase,
            "AttenuationVerifier: child maxPerPurchase exceeds parent limit"
        );
        require(childMaxPerPurchase <= childTotalBudget, "AttenuationVerifier: child maxPerPurchase exceeds child total budget");
        require(childExpiry > block.timestamp, "AttenuationVerifier: child expiry in past");
        require(childExpiry <= parentCap.expiresAt, "AttenuationVerifier: child expiry exceeds parent expiry");

        if (parentCap.allowedVendor != address(0)) {
            require(
                childVendor == parentCap.allowedVendor,
                "AttenuationVerifier: child vendor outside parent scope"
            );
        }

        if (parentCap.resourceScope != bytes32(0)) {
            require(
                childResourceScope == parentCap.resourceScope,
                "AttenuationVerifier: child resource scope outside parent"
            );
        }

        if (!parentCap.allowFurtherDelegation) {
            require(!childCanDelegate, "AttenuationVerifier: child cannot enable delegation");
        }

        // Atomic decrement
        parentCap.remainingBudget -= childTotalBudget;

        capabilities[childCapId] = Capability({
            capabilityId: childCapId,
            agent: child,
            parent: parentCap.agent,
            maxPerPurchase: childMaxPerPurchase,
            totalBudget: childTotalBudget,
            remainingBudget: childTotalBudget,
            reservedBudget: 0,
            spentBudget: 0,
            allowedVendor: childVendor,
            resourceScope: childResourceScope,
            validFrom: block.timestamp,
            expiresAt: childExpiry,
            depth: parentCap.depth + 1,
            allowFurtherDelegation: childCanDelegate,
            active: true
        });

        agentToCapabilityId[child] = childCapId;
        parentCapabilityId[childCapId] = parentCapId;
        capabilityAllowedActions[childCapId] = childActions;

        emit CapabilityCreated(
            childCapId,
            parentCap.agent,
            child,
            childMaxPerPurchase,
            childTotalBudget,
            childVendor,
            childResourceScope,
            childExpiry,
            parentCap.depth + 1
        );
    }
    function delegate(
        address parent,
        address child,
        uint256 childBudget,
        address childVendor,
        uint256 childExpiry
    ) external {
        bytes32 parentCapId = agentToCapabilityId[parent];
        require(parentCapId != bytes32(0), "AttenuationVerifier: parent capability not found");

        bytes32 childCapId = keccak256(abi.encodePacked(parent, child, block.timestamp, childBudget));

        Capability storage parentCap = capabilities[parentCapId];

        require(parentCap.active, "AttenuationVerifier: parent capability inactive");
        require(block.timestamp <= parentCap.expiresAt, "AttenuationVerifier: parent expired");
        require(
            msg.sender == parent || msg.sender == administrator,
            "AttenuationVerifier: caller not authorized parent"
        );
        require(parentCap.depth < MAX_DELEGATION_DEPTH, "AttenuationVerifier: max delegation depth exceeded");
        require(childBudget <= parentCap.remainingBudget, "AttenuationVerifier: budget exceeds parent remaining");

        parentCap.remainingBudget -= childBudget;

        capabilities[childCapId] = Capability({
            capabilityId: childCapId,
            agent: child,
            parent: parent,
            maxPerPurchase: childBudget,
            totalBudget: childBudget,
            remainingBudget: childBudget,
            reservedBudget: 0,
            spentBudget: 0,
            allowedVendor: childVendor,
            resourceScope: bytes32(0),
            validFrom: block.timestamp,
            expiresAt: childExpiry,
            depth: parentCap.depth + 1,
            allowFurtherDelegation: false,
            active: true
        });

        agentToCapabilityId[child] = childCapId;
        parentCapabilityId[childCapId] = parentCapId;
        capabilityAllowedActions[childCapId] = capabilityAllowedActions[parentCapId] != 0
            ? capabilityAllowedActions[parentCapId]
            : DEFAULT_ALL_ACTIONS;

        emit CapabilityCreated(
            childCapId,
            parent,
            child,
            childBudget,
            childBudget,
            childVendor,
            bytes32(0),
            childExpiry,
            parentCap.depth + 1
        );
    }

    function hasActionPermission(bytes32 capId, uint8 actionBit) public view returns (bool) {
        uint8 actions = capabilityAllowedActions[capId];
        if (actions == 0) actions = DEFAULT_ALL_ACTIONS;
        return (actions & actionBit) == actionBit;
    }

    /**
     * @notice Execution-time validation and atomic budget reservation called by ActionLedger.
     *         Performs recursive ancestry validation: invalidates authorization if any ancestor
     *         capability or ancestor agent is inactive, suspended, revoked, or expired.
     */
    function verifyAndReserveBudget(
        bytes32 capId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 resourceScope
    ) external override onlyActionLedger returns (bool) {
        return _verifyAndReserveBudgetInternal(capId, agent, vendor, amount, resourceScope, ACTION_PURCHASE);
    }

    function verifyAndReserveBudgetWithAction(
        bytes32 capId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 resourceScope,
        uint8 actionType
    ) external override onlyActionLedger returns (bool) {
        return _verifyAndReserveBudgetInternal(capId, agent, vendor, amount, resourceScope, actionType);
    }

    function _verifyAndReserveBudgetInternal(
        bytes32 capId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 resourceScope,
        uint8 actionType
    ) internal returns (bool) {
        Capability storage cap = capabilities[capId];

        require(cap.validFrom != 0, "AttenuationVerifier: capability does not exist");
        require(cap.active, "AttenuationVerifier: capability inactive or revoked");
        require(block.timestamp <= cap.expiresAt, "AttenuationVerifier: capability expired");
        require(cap.agent == agent, "AttenuationVerifier: capability bearer mismatch");
        require(amount <= cap.maxPerPurchase, "AttenuationVerifier: amount exceeds per-purchase limit");
        require(amount <= cap.remainingBudget, "AttenuationVerifier: amount exceeds remaining budget");

        // Strict action-type permission enforcement
        require(hasActionPermission(capId, actionType), "AttenuationVerifier: action type not permitted");

        // Verify child agent active in AgentRegistry
        if (address(agentRegistry) != address(0)) {
            require(agentRegistry.isActive(agent), "AttenuationVerifier: child agent inactive or revoked");
        }

        // Bounded ancestry validation to eliminate stale child capabilities
        bytes32 ancestorCapId = parentCapabilityId[capId];
        address ancestorAgent = cap.parent;
        uint8 depthCount = 0;

        while (ancestorCapId != bytes32(0) && depthCount <= MAX_DELEGATION_DEPTH) {
            Capability storage ancestorCap = capabilities[ancestorCapId];
            require(ancestorCap.validFrom != 0, "AttenuationVerifier: ancestor capability does not exist");
            require(ancestorCap.active, "AttenuationVerifier: ancestor capability inactive or revoked");
            require(block.timestamp <= ancestorCap.expiresAt, "AttenuationVerifier: ancestor capability expired");
            require(ancestorCap.agent == ancestorAgent, "AttenuationVerifier: ancestor agent mismatch");

            if (address(agentRegistry) != address(0)) {
                require(agentRegistry.isActive(ancestorAgent), "AttenuationVerifier: ancestor agent inactive or revoked");
            }

            ancestorAgent = ancestorCap.parent;
            ancestorCapId = parentCapabilityId[ancestorCapId];
            depthCount++;
        }
        require(depthCount <= MAX_DELEGATION_DEPTH, "AttenuationVerifier: max delegation depth exceeded");

        if (cap.allowedVendor != address(0)) {
            require(cap.allowedVendor == vendor, "AttenuationVerifier: vendor not allowed");
        }

        if (cap.resourceScope != bytes32(0)) {
            require(cap.resourceScope == resourceScope, "AttenuationVerifier: resource scope mismatch");
        }

        // Atomic budget reservation
        cap.remainingBudget -= amount;
        cap.reservedBudget += amount;

        emit BudgetReserved(capId, agent, amount, cap.remainingBudget, cap.reservedBudget);
        return true;
    }

    /**
     * @notice Finalize spend upon successful settlement completion.
     */
    function finalizeSpend(bytes32 capId, uint256 amount) external override onlyActionLedger {
        Capability storage cap = capabilities[capId];
        require(cap.reservedBudget >= amount, "AttenuationVerifier: insufficient reserved budget");

        cap.reservedBudget -= amount;
        cap.spentBudget += amount;

        emit SpendFinalized(capId, amount, cap.reservedBudget, cap.spentBudget);
    }

    /**
     * @notice Release reserved budget back to remaining budget upon rejection or failure.
     */
    function releaseReservedBudget(bytes32 capId, uint256 amount) external override onlyActionLedger {
        Capability storage cap = capabilities[capId];
        require(cap.reservedBudget >= amount, "AttenuationVerifier: insufficient reserved budget");

        cap.reservedBudget -= amount;
        cap.remainingBudget += amount;

        emit ReservedBudgetReleased(capId, amount, cap.remainingBudget, cap.reservedBudget);
    }

    /**
     * @notice Revoke a capability.
     */
    function revokeCapability(bytes32 capId) external {
        Capability storage cap = capabilities[capId];
        require(cap.active, "AttenuationVerifier: already inactive");
        require(
            msg.sender == administrator || msg.sender == cap.parent || msg.sender == cap.agent,
            "AttenuationVerifier: unauthorized revoke caller"
        );

        cap.active = false;
        emit CapabilityRevoked(capId, cap.agent);
    }

    /**
     * @notice Legacy revoke by agent address.
     */
    function revoke(address agent) external {
        bytes32 capId = agentToCapabilityId[agent];
        require(capId != bytes32(0), "AttenuationVerifier: capability not found");
        Capability storage cap = capabilities[capId];
        require(
            msg.sender == administrator || msg.sender == cap.parent || msg.sender == agent,
            "AttenuationVerifier: unauthorized revoke"
        );

        cap.active = false;
        emit CapabilityRevoked(capId, agent);
    }

    /**
     * @notice Execution-time read-only view validation including full ancestor chain.
     */
    function checkAction(
        address agent,
        uint256 amount,
        address vendor
    ) external view override returns (bool) {
        bytes32 capId = agentToCapabilityId[agent];
        if (capId == bytes32(0)) return false;

        Capability memory cap = capabilities[capId];
        if (!cap.active) return false;
        if (block.timestamp > cap.expiresAt) return false;
        if (amount > cap.maxPerPurchase) return false;
        if (amount > cap.remainingBudget) return false;
        if (cap.allowedVendor != address(0) && cap.allowedVendor != vendor) return false;

        if (address(agentRegistry) != address(0)) {
            if (!agentRegistry.isActive(agent)) return false;
        }

        // Validate ancestor chain
        bytes32 ancestorCapId = parentCapabilityId[capId];
        address ancestorAgent = cap.parent;
        uint8 depthCount = 0;

        while (ancestorCapId != bytes32(0) && depthCount <= MAX_DELEGATION_DEPTH) {
            Capability memory ancestorCap = capabilities[ancestorCapId];
            if (!ancestorCap.active) return false;
            if (block.timestamp > ancestorCap.expiresAt) return false;
            if (ancestorCap.agent != ancestorAgent) return false;

            if (address(agentRegistry) != address(0)) {
                if (!agentRegistry.isActive(ancestorAgent)) return false;
            }

            ancestorAgent = ancestorCap.parent;
            ancestorCapId = parentCapabilityId[ancestorCapId];
            depthCount++;
        }
        if (depthCount > MAX_DELEGATION_DEPTH) return false;

        return true;
    }

    function getCapability(
        address agent
    ) external view returns (address, uint256, address, uint256, bool) {
        bytes32 capId = agentToCapabilityId[agent];
        Capability memory cap = capabilities[capId];
        return (cap.agent, cap.remainingBudget, cap.allowedVendor, cap.expiresAt, cap.active);
    }

    function getCapabilityById(
        bytes32 capId
    ) external view returns (Capability memory) {
        return capabilities[capId];
    }
}
