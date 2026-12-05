// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./AgentRegistry.sol";
import "./AttenuationVerifier.sol";

/**
 * @title ActionLedger
 * @notice Immutable audit ledger for autonomous agent actions under a hardened
 *         two-phase (Authorization -> Execution/Settlement) lifecycle.
 *         Enforces non-repudiation, agent caller authentication, role checks via
 *         AgentRegistry, and atomic budget reservation via AttenuationVerifier.
 */
contract ActionLedger {
    enum ActionStatus {
        None,
        Authorized,
        Completed,
        Rejected
    }

    struct Action {
        bytes32 actionId;
        bytes32 capabilityId;
        address agent;
        address vendor;
        uint256 amount;
        bytes32 decisionHash;
        bytes32 resultHash;
        uint256 timestamp;
        uint256 completedTimestamp;
        ActionStatus status;
        bytes32 resourceScope;
    }

    uint8 public constant ACTION_PURCHASE = 0x04;

    struct AuthorizationRequest {
        bytes32 actionId;
        bytes32 capabilityId;
        address agent;
        address vendor;
        uint256 amount;
        bytes32 decisionHash;
        bytes32 resourceScope;
        uint256 nonce;
        uint256 expiry;
        uint8 actionType;
    }

    address public administrator;
    address public paymentProvider;
    IAgentRegistry public agentRegistry;
    IAttenuationVerifier public attenuationVerifier;

    mapping(bytes32 => Action) private actions;
    bytes32[] private actionHistory;
    mapping(bytes32 => bool) public executedNonces;

    // EIP-712 Domain Separator & Typehashes
    bytes32 public immutable DOMAIN_SEPARATOR;
    bytes32 public constant AUTHORIZE_TYPEHASH = keccak256(
        "AuthorizeAction(bytes32 actionId,bytes32 capabilityId,address agent,address vendor,uint256 amount,bytes32 decisionHash,bytes32 resourceScope,uint256 nonce,uint256 expiry,uint8 actionType)"
    );

    event ActionAuthorized(
        bytes32 indexed actionId,
        bytes32 indexed capabilityId,
        address indexed agent,
        address vendor,
        uint256 amount,
        bytes32 decisionHash
    );

    event ActionCompleted(
        bytes32 indexed actionId,
        bytes32 resultHash,
        uint256 completedTimestamp
    );

    event ActionRejected(
        bytes32 indexed actionId,
        bytes32 reasonHash
    );

    event ActionRecorded(
        bytes32 indexed actionId,
        address indexed agent,
        address indexed vendor,
        uint256 amount,
        ActionStatus status
    );

    event PaymentProviderSet(address indexed provider);
    event AgentRegistryBound(address indexed registry);
    event AttenuationVerifierBound(address indexed verifier);

    modifier onlyAdministrator() {
        require(msg.sender == administrator, "ActionLedger: not administrator");
        _;
    }

    constructor() {
        administrator = msg.sender;

        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("VerifiableAgentActionLedger")),
                keccak256(bytes("2")),
                block.chainid,
                address(this)
            )
        );
    }

    function setPaymentProvider(address _provider) external onlyAdministrator {
        require(_provider != address(0), "ActionLedger: zero payment provider address");
        paymentProvider = _provider;
        emit PaymentProviderSet(_provider);
    }

    function setAgentRegistry(address _registry) external onlyAdministrator {
        require(_registry != address(0), "ActionLedger: zero registry address");
        agentRegistry = IAgentRegistry(_registry);
        emit AgentRegistryBound(_registry);
    }

    function setAttenuationVerifier(address _verifier) external onlyAdministrator {
        require(_verifier != address(0), "ActionLedger: zero verifier address");
        attenuationVerifier = IAttenuationVerifier(_verifier);
        emit AttenuationVerifierBound(_verifier);
    }

    function _executeAuthorize(
        bytes32 actionId,
        bytes32 capabilityId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 decisionHash,
        bytes32 resourceScope,
        uint8 actionType
    ) internal {
        require(actionId != bytes32(0), "ActionLedger: invalid action ID");
        require(agent != address(0), "ActionLedger: invalid agent");
        require(vendor != address(0), "ActionLedger: invalid vendor");
        require(amount > 0, "ActionLedger: invalid amount");
        require(decisionHash != bytes32(0), "ActionLedger: invalid decision hash");
        require(actions[actionId].timestamp == 0, "ActionLedger: action already exists");

        // Verify agent & vendor roles via AgentRegistry if bound
        if (address(agentRegistry) != address(0)) {
            require(
                agentRegistry.isValidAgent(agent, IAgentRegistry.AgentType.ShoppingSubAgent),
                "ActionLedger: agent not active ShoppingSubAgent"
            );
            require(
                agentRegistry.isValidAgent(vendor, IAgentRegistry.AgentType.VendorAgent),
                "ActionLedger: vendor not active VendorAgent"
            );
        }

        // Enforce capability attenuation and atomic budget reservation
        if (address(attenuationVerifier) != address(0)) {
            bytes32 capId = capabilityId;
            if (capId == bytes32(0)) {
                capId = AttenuationVerifier(address(attenuationVerifier)).agentToCapabilityId(agent);
            }
            require(capId != bytes32(0), "ActionLedger: active capability required");

            bool reserved = attenuationVerifier.verifyAndReserveBudgetWithAction(
                capId,
                agent,
                vendor,
                amount,
                resourceScope,
                actionType
            );
            require(reserved, "ActionLedger: budget reservation failed");
            capabilityId = capId;
        }

        actions[actionId] = Action({
            actionId: actionId,
            capabilityId: capabilityId,
            agent: agent,
            vendor: vendor,
            amount: amount,
            decisionHash: decisionHash,
            resultHash: bytes32(0),
            timestamp: block.timestamp,
            completedTimestamp: 0,
            status: ActionStatus.Authorized,
            resourceScope: resourceScope
        });

        actionHistory.push(actionId);

        emit ActionAuthorized(actionId, capabilityId, agent, vendor, amount, decisionHash);
        emit ActionRecorded(actionId, agent, vendor, amount, ActionStatus.Authorized);
    }

    /**
     * @notice Phase 1: Authorize an action on-chain.
     *         Requires caller authentication, registry checks, and atomic budget reservation.
     */
    function authorizeAction(
        bytes32 actionId,
        bytes32 capabilityId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 decisionHash,
        bytes32 resourceScope
    ) public {
        require(
            msg.sender == agent,
            "ActionLedger: caller is not authorized agent"
        );

        _executeAuthorize(
            actionId,
            capabilityId,
            agent,
            vendor,
            amount,
            decisionHash,
            resourceScope,
            ACTION_PURCHASE
        );
    }

    /**
     * @notice Authorize an action on-chain with an explicit action type bitmask.
     */
    function authorizeActionWithAction(
        bytes32 actionId,
        bytes32 capabilityId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 decisionHash,
        bytes32 resourceScope,
        uint8 actionType
    ) public {
        require(
            msg.sender == agent,
            "ActionLedger: caller is not authorized agent"
        );

        _executeAuthorize(
            actionId,
            capabilityId,
            agent,
            vendor,
            amount,
            decisionHash,
            resourceScope,
            actionType
        );
    }

    /**
     * @notice Backwards-compatible 5-parameter authorizeAction overload.
     */
    function authorizeAction(
        bytes32 actionId,
        address agent,
        address vendor,
        uint256 amount,
        bytes32 decisionHash
    ) external {
        authorizeAction(
            actionId,
            bytes32(0),
            agent,
            vendor,
            amount,
            decisionHash,
            bytes32(0)
        );
    }

    /**
     * @notice Phase 1 with EIP-712 structured cryptographic signature.
     *         Allows relayer execution without compromising agent sovereign authorization.
     */
    function authorizeActionWithSig(
        AuthorizationRequest calldata req,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp <= req.expiry, "ActionLedger: signature expired");

        bytes32 nonceKey = keccak256(abi.encodePacked(req.agent, req.nonce));
        require(!executedNonces[nonceKey], "ActionLedger: nonce already executed");
        executedNonces[nonceKey] = true;

        bytes32 structHash = keccak256(
            abi.encode(
                AUTHORIZE_TYPEHASH,
                req.actionId,
                req.capabilityId,
                req.agent,
                req.vendor,
                req.amount,
                req.decisionHash,
                req.resourceScope,
                req.nonce,
                req.expiry,
                req.actionType
            )
        );

        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash)
        );

        address recoveredSigner = ecrecover(digest, v, r, s);
        require(
            recoveredSigner != address(0) && recoveredSigner == req.agent,
            "ActionLedger: invalid EIP-712 signature"
        );

        _executeAuthorize(
            req.actionId,
            req.capabilityId,
            req.agent,
            req.vendor,
            req.amount,
            req.decisionHash,
            req.resourceScope,
            req.actionType
        );
    }

    /**
     * @notice Phase 2: Record completion after settlement and fulfillment.
     *         Strictly restricted to registered Payment Provider or Administrator.
     */
    function completeAction(
        bytes32 actionId,
        bytes32 resultHash
    ) external {
        Action storage action = actions[actionId];
        require(action.timestamp != 0, "ActionLedger: action not found");
        require(action.status == ActionStatus.Authorized, "ActionLedger: action not in authorized state");
        require(resultHash != bytes32(0), "ActionLedger: invalid result hash");

        // CRITICAL: Restrict settlement exclusively to designated Payment Provider
        bool isPaymentAuth = (msg.sender == paymentProvider);
        if (!isPaymentAuth && address(agentRegistry) != address(0)) {
            isPaymentAuth = agentRegistry.isPaymentProvider(msg.sender);
        }
        require(isPaymentAuth, "ActionLedger: caller is not authorized payment provider");

        // Finalize spend in AttenuationVerifier
        if (address(attenuationVerifier) != address(0) && action.capabilityId != bytes32(0)) {
            attenuationVerifier.finalizeSpend(action.capabilityId, action.amount);
        }

        action.resultHash = resultHash;
        action.completedTimestamp = block.timestamp;
        action.status = ActionStatus.Completed;

        emit ActionCompleted(actionId, resultHash, block.timestamp);
        emit ActionRecorded(actionId, action.agent, action.vendor, action.amount, ActionStatus.Completed);
    }

    /**
     * @notice Reject an action and release reserved budget back to spendable pool.
     */
    function rejectAction(
        bytes32 actionId,
        bytes32 reasonHash
    ) external {
        Action storage action = actions[actionId];
        require(action.timestamp != 0, "ActionLedger: action not found");
        require(action.status == ActionStatus.Authorized, "ActionLedger: action not in authorized state");

        // Authorized parties to reject: Agent, Payment Provider, Administrator
        bool isAuthorized = (msg.sender == action.agent || msg.sender == paymentProvider || msg.sender == administrator);
        if (!isAuthorized && address(agentRegistry) != address(0)) {
            isAuthorized = agentRegistry.isPaymentProvider(msg.sender);
        }
        require(isAuthorized, "ActionLedger: unauthorized reject caller");

        // Release reserved budget in AttenuationVerifier
        if (address(attenuationVerifier) != address(0) && action.capabilityId != bytes32(0)) {
            attenuationVerifier.releaseReservedBudget(action.capabilityId, action.amount);
        }

        action.status = ActionStatus.Rejected;
        action.resultHash = reasonHash;

        emit ActionRejected(actionId, reasonHash);
        emit ActionRecorded(actionId, action.agent, action.vendor, action.amount, ActionStatus.Rejected);
    }

    function getAction(
        bytes32 actionId
    )
        external
        view
        returns (
            bytes32,
            address,
            address,
            uint256,
            bytes32,
            bytes32,
            uint256,
            ActionStatus
        )
    {
        Action memory action = actions[actionId];

        return (
            action.actionId,
            action.agent,
            action.vendor,
            action.amount,
            action.decisionHash,
            action.resultHash,
            action.timestamp,
            action.status
        );
    }

    function getActionDetails(
        bytes32 actionId
    )
        external
        view
        returns (
            bytes32,
            address,
            address,
            uint256,
            bytes32,
            bytes32,
            uint256,
            uint256,
            ActionStatus,
            bytes32,
            bytes32
        )
    {
        Action memory action = actions[actionId];

        return (
            action.actionId,
            action.agent,
            action.vendor,
            action.amount,
            action.decisionHash,
            action.resultHash,
            action.timestamp,
            action.completedTimestamp,
            action.status,
            action.capabilityId,
            action.resourceScope
        );
    }

    function actionExists(bytes32 actionId) external view returns (bool) {
        return actions[actionId].timestamp != 0;
    }

    function getActionCount() external view returns (uint256) {
        return actionHistory.length;
    }

    function getActionIdAtIndex(uint256 index) external view returns (bytes32) {
        require(index < actionHistory.length, "ActionLedger: index out of bounds");
        return actionHistory[index];
    }
}
