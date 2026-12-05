// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IAgentRegistry
 * @notice Standard interface for the AgentRegistry contract.
 */
interface IAgentRegistry {
    enum AgentType {
        RootAgent,
        ShoppingSubAgent,
        VendorAgent,
        PaymentAgent,
        Auditor
    }

    enum AgentStatus {
        Inactive,
        Active,
        Suspended,
        Revoked
    }

    struct Agent {
        address agentAddress;
        AgentType agentType;
        AgentStatus status;
        uint256 registeredAt;
        bytes32 metadataHash;
    }

    function isActive(address agentAddress) external view returns (bool);
    function isValidAgent(address agentAddress, AgentType expectedType) external view returns (bool);
    function isPaymentProvider(address agentAddress) external view returns (bool);
    function getAgent(address agentAddress) external view returns (address, AgentType, bool, uint256, bytes32);
}

/**
 * @title AgentRegistry
 * @notice Registry of autonomous agents and system participants in the verifiable
 *         execution framework. Enforces cryptographic identity, role binding,
 *         and operational lifecycle status.
 */
contract AgentRegistry is IAgentRegistry {
    address public administrator;
    address public consortiumGovernor;

    mapping(address => Agent) private agents;
    address[] private registeredAgentList;

    event AgentRegistered(
        address indexed agentAddress,
        AgentType indexed agentType,
        bytes32 metadataHash
    );

    event AgentStatusChanged(
        address indexed agentAddress,
        AgentStatus indexed oldStatus,
        AgentStatus indexed newStatus
    );

    event AgentRevoked(address indexed agentAddress);
    event AgentReactivated(address indexed agentAddress);
    event AgentSuspended(address indexed agentAddress);
    event GovernorUpdated(address indexed newGovernor);
    event AdministratorTransferred(address indexed oldAdmin, address indexed newAdmin);

    modifier onlyAuthorized() {
        require(
            msg.sender == administrator || (consortiumGovernor != address(0) && msg.sender == consortiumGovernor),
            "AgentRegistry: caller is not authorized administrator or governor"
        );
        _;
    }

    modifier onlyAdministrator() {
        require(
            msg.sender == administrator,
            "AgentRegistry: not administrator"
        );
        _;
    }

    constructor() {
        administrator = msg.sender;
    }

    function setConsortiumGovernor(address _governor) external onlyAdministrator {
        require(_governor != address(0), "AgentRegistry: zero governor address");
        consortiumGovernor = _governor;
        emit GovernorUpdated(_governor);
    }

    function transferAdministrator(address _newAdmin) external onlyAdministrator {
        require(_newAdmin != address(0), "AgentRegistry: zero admin address");
        emit AdministratorTransferred(administrator, _newAdmin);
        administrator = _newAdmin;
    }

    /**
     * @notice Register a new agent with a defined role and metadata commitment.
     */
    function registerAgent(
        address agentAddress,
        AgentType agentType,
        bytes32 metadataHash
    ) external onlyAuthorized {
        require(agentAddress != address(0), "AgentRegistry: zero address");
        require(
            agents[agentAddress].status != AgentStatus.Active,
            "AgentRegistry: agent already active"
        );

        if (agents[agentAddress].registeredAt == 0) {
            registeredAgentList.push(agentAddress);
        }

        agents[agentAddress] = Agent({
            agentAddress: agentAddress,
            agentType: agentType,
            status: AgentStatus.Active,
            registeredAt: block.timestamp,
            metadataHash: metadataHash
        });

        emit AgentRegistered(agentAddress, agentType, metadataHash);
        emit AgentStatusChanged(agentAddress, AgentStatus.Inactive, AgentStatus.Active);
    }

    /**
     * @notice Suspend an active agent temporarily.
     */
    function suspendAgent(address agentAddress) external onlyAuthorized {
        Agent storage agent = agents[agentAddress];
        require(agent.registeredAt != 0, "AgentRegistry: agent not registered");
        require(agent.status == AgentStatus.Active, "AgentRegistry: agent not active");

        AgentStatus oldStatus = agent.status;
        agent.status = AgentStatus.Suspended;

        emit AgentSuspended(agentAddress);
        emit AgentStatusChanged(agentAddress, oldStatus, AgentStatus.Suspended);
    }

    /**
     * @notice Revoke an active or suspended agent permanently.
     */
    function revokeAgent(address agentAddress) external onlyAuthorized {
        Agent storage agent = agents[agentAddress];
        require(agent.registeredAt != 0, "AgentRegistry: agent not registered");
        require(agent.status != AgentStatus.Revoked, "AgentRegistry: agent already revoked");

        AgentStatus oldStatus = agent.status;
        agent.status = AgentStatus.Revoked;

        emit AgentRevoked(agentAddress);
        emit AgentStatusChanged(agentAddress, oldStatus, AgentStatus.Revoked);
    }

    /**
     * @notice Reactivate a previously suspended agent.
     */
    function reactivateAgent(address agentAddress) external onlyAuthorized {
        Agent storage agent = agents[agentAddress];
        require(agent.registeredAt != 0, "AgentRegistry: agent not registered");
        require(agent.status == AgentStatus.Suspended, "AgentRegistry: only suspended agents can be reactivated");

        AgentStatus oldStatus = agent.status;
        agent.status = AgentStatus.Active;

        emit AgentReactivated(agentAddress);
        emit AgentStatusChanged(agentAddress, oldStatus, AgentStatus.Active);
    }

    /**
     * @notice Check whether an agent is currently Active.
     */
    function isActive(address agentAddress) external view override returns (bool) {
        return agents[agentAddress].status == AgentStatus.Active;
    }

    /**
     * @notice Check whether an agent is Active and holds the expected role.
     */
    function isValidAgent(
        address agentAddress,
        AgentType expectedType
    ) external view override returns (bool) {
        return agents[agentAddress].status == AgentStatus.Active && agents[agentAddress].agentType == expectedType;
    }

    /**
     * @notice Check whether a given address is an active Payment Agent.
     */
    function isPaymentProvider(address agentAddress) external view override returns (bool) {
        return agents[agentAddress].status == AgentStatus.Active && agents[agentAddress].agentType == AgentType.PaymentAgent;
    }

    /**
     * @notice Retrieve complete information about an agent.
     */
    function getAgent(
        address agentAddress
    )
        external
        view
        override
        returns (
            address,
            AgentType,
            bool,
            uint256,
            bytes32
        )
    {
        Agent memory agent = agents[agentAddress];
        return (
            agent.agentAddress,
            agent.agentType,
            agent.status == AgentStatus.Active,
            agent.registeredAt,
            agent.metadataHash
        );
    }

    /**
     * @notice Retrieve agent status enum directly.
     */
    function getAgentStatus(address agentAddress) external view returns (AgentStatus) {
        return agents[agentAddress].status;
    }

    function getRegisteredAgentCount() external view returns (uint256) {
        return registeredAgentList.length;
    }

    function getRegisteredAgentAtIndex(uint256 index) external view returns (address) {
        require(index < registeredAgentList.length, "AgentRegistry: index out of bounds");
        return registeredAgentList[index];
    }
}
