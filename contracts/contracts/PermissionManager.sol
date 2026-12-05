// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title PermissionManager
 * @notice [LEGACY / DEPRECATED] Flat permission registry from initial prototype.
 * @dev Superseded by AttenuationVerifier.sol, which provides hierarchical parent-child
 *      Macaroon-style capability attenuation, delegation depth limits, and stateful
 *      budget reservation. Retained strictly for backward compatibility and archival reference.
 */
contract PermissionManager {
    struct Permission {
        address agent;
        uint256 maxBudget;
        address allowedVendor;
        uint256 expiresAt;
        bool active;
    }

    address public immutable administrator;

    mapping(address => Permission) private permissions;

    event PermissionGranted(
        address indexed agent,
        uint256 maxBudget,
        address indexed allowedVendor,
        uint256 expiresAt
    );

    event PermissionRevoked(
        address indexed agent
    );

    modifier onlyAdministrator() {
        require(
            msg.sender == administrator,
            "PermissionManager: not administrator"
        );
        _;
    }

    constructor() {
        administrator = msg.sender;
    }

    function grantPermission(
        address agent,
        uint256 maxBudget,
        address allowedVendor,
        uint256 expiresAt
    ) external onlyAdministrator {
        require(agent != address(0), "PermissionManager: zero agent");
        require(expiresAt > block.timestamp, "PermissionManager: invalid expiry");

        permissions[agent] = Permission({
            agent: agent,
            maxBudget: maxBudget,
            allowedVendor: allowedVendor,
            expiresAt: expiresAt,
            active: true
        });

        emit PermissionGranted(agent, maxBudget, allowedVendor, expiresAt);
    }

    function revokePermission(address agent) external onlyAdministrator {
        require(permissions[agent].active, "PermissionManager: permission inactive");
        permissions[agent].active = false;
        emit PermissionRevoked(agent);
    }

    function checkAction(
        address agent,
        uint256 amount,
        address vendor
    ) external view returns (bool) {
        Permission memory permission = permissions[agent];

        if (!permission.active) return false;
        if (block.timestamp > permission.expiresAt) return false;
        if (amount > permission.maxBudget) return false;
        if (permission.allowedVendor != address(0) && permission.allowedVendor != vendor) return false;

        return true;
    }

    function getPermission(
        address agent
    )
        external
        view
        returns (
            address,
            uint256,
            address,
            uint256,
            bool
        )
    {
        Permission memory permission = permissions[agent];
        return (
            permission.agent,
            permission.maxBudget,
            permission.allowedVendor,
            permission.expiresAt,
            permission.active
        );
    }
}
