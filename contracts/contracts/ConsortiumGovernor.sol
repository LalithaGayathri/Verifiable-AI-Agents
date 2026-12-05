// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./AgentRegistry.sol";

/**
 * @title ConsortiumGovernor
 * @notice Enforces 3-of-4 multi-signature consensus among the consortium validators
 *         (User, Vendor, Payment Provider, Independent Auditor) for critical administrative
 *         operations, including rogue agent revocation and emergency governance actions.
 */
contract ConsortiumGovernor {
    uint256 public constant REQUIRED_APPROVALS = 3;

    enum ActionType {
        GenericNotice,
        RevokeAgent,
        SuspendAgent,
        ReactivateAgent
    }

    struct Proposal {
        bytes32 proposalId;
        bytes32 proposalHash;
        ActionType actionType;
        address targetAddress;
        uint256 approvalCount;
        bool executed;
    }

    address[] public governors;
    AgentRegistry public agentRegistry;
    address public administrator;

    mapping(address => bool) public isGovernor;
    mapping(bytes32 => Proposal) public proposals;
    mapping(bytes32 => mapping(address => bool)) public approved;

    event ProposalCreated(
        bytes32 indexed proposalId,
        bytes32 proposalHash,
        ActionType actionType,
        address indexed targetAddress
    );

    event ProposalApproved(
        bytes32 indexed proposalId,
        address indexed governor
    );

    event ProposalExecuted(
        bytes32 indexed proposalId,
        ActionType actionType,
        address indexed targetAddress
    );

    event AgentRegistryBound(address indexed registry);

    modifier onlyGovernor() {
        require(isGovernor[msg.sender], "ConsortiumGovernor: not governor");
        _;
    }

    modifier onlyAdministrator() {
        require(msg.sender == administrator, "ConsortiumGovernor: not administrator");
        _;
    }

    constructor(address[] memory initialGovernors) {
        require(initialGovernors.length == 4, "ConsortiumGovernor: requires four governors");
        administrator = msg.sender;

        for (uint256 i = 0; i < initialGovernors.length; i++) {
            require(initialGovernors[i] != address(0), "ConsortiumGovernor: zero governor");
            require(!isGovernor[initialGovernors[i]], "ConsortiumGovernor: duplicate governor");

            isGovernor[initialGovernors[i]] = true;
            governors.push(initialGovernors[i]);
        }
    }

    function setAgentRegistry(address _registry) external onlyAdministrator {
        require(_registry != address(0), "ConsortiumGovernor: zero registry");
        agentRegistry = AgentRegistry(_registry);
        emit AgentRegistryBound(_registry);
    }

    /**
     * @notice Create a governance proposal for an administrative action.
     */
    function createProposal(
        bytes32 proposalId,
        bytes32 proposalHash,
        ActionType actionType,
        address targetAddress
    ) external onlyGovernor {
        require(proposalId != bytes32(0), "ConsortiumGovernor: invalid proposal ID");
        require(!proposals[proposalId].executed, "ConsortiumGovernor: proposal executed");
        require(proposals[proposalId].proposalId == bytes32(0), "ConsortiumGovernor: proposal exists");

        proposals[proposalId] = Proposal({
            proposalId: proposalId,
            proposalHash: proposalHash,
            actionType: actionType,
            targetAddress: targetAddress,
            approvalCount: 0,
            executed: false
        });

        emit ProposalCreated(proposalId, proposalHash, actionType, targetAddress);
    }

    /**
     * @notice Legacy 2-argument createProposal overload.
     */
    function createProposal(
        bytes32 proposalId,
        bytes32 proposalHash
    ) external onlyGovernor {
        require(proposalId != bytes32(0), "ConsortiumGovernor: invalid proposal ID");
        require(!proposals[proposalId].executed, "ConsortiumGovernor: proposal executed");
        require(proposals[proposalId].proposalId == bytes32(0), "ConsortiumGovernor: proposal exists");

        proposals[proposalId] = Proposal({
            proposalId: proposalId,
            proposalHash: proposalHash,
            actionType: ActionType.GenericNotice,
            targetAddress: address(0),
            approvalCount: 0,
            executed: false
        });

        emit ProposalCreated(proposalId, proposalHash, ActionType.GenericNotice, address(0));
    }

    /**
     * @notice Approve a proposal. When 3 approvals are reached, executes the designated action.
     */
    function approveProposal(bytes32 proposalId) external onlyGovernor {
        Proposal storage proposal = proposals[proposalId];

        require(proposal.proposalId != bytes32(0), "ConsortiumGovernor: proposal not found");
        require(!proposal.executed, "ConsortiumGovernor: already executed");
        require(!approved[proposalId][msg.sender], "ConsortiumGovernor: already approved");

        approved[proposalId][msg.sender] = true;
        proposal.approvalCount++;

        emit ProposalApproved(proposalId, msg.sender);

        if (proposal.approvalCount >= REQUIRED_APPROVALS) {
            proposal.executed = true;

            // Execute restricted operational governance action
            if (address(agentRegistry) != address(0) && proposal.targetAddress != address(0)) {
                if (proposal.actionType == ActionType.RevokeAgent) {
                    agentRegistry.revokeAgent(proposal.targetAddress);
                } else if (proposal.actionType == ActionType.SuspendAgent) {
                    agentRegistry.suspendAgent(proposal.targetAddress);
                } else if (proposal.actionType == ActionType.ReactivateAgent) {
                    agentRegistry.reactivateAgent(proposal.targetAddress);
                }
            }

            emit ProposalExecuted(proposalId, proposal.actionType, proposal.targetAddress);
        }
    }

    function getApprovalCount(bytes32 proposalId) external view returns (uint256) {
        return proposals[proposalId].approvalCount;
    }

    function isProposalExecuted(bytes32 proposalId) external view returns (bool) {
        return proposals[proposalId].executed;
    }
}
