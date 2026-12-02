// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";

import {IERC7984} from "@openzeppelin/confidential-contracts/interfaces/IERC7984.sol";

import {ConfidentialDecoyTransfer} from "./ConfidentialDecoyTransfer.sol";

/**
 * @title ConfidentialDecoyTransferFactory
 *
 * @dev Deploys one {ConfidentialDecoyTransfer} per ERC-7984 token, at an address derived from the
 * token so callers can compute it off-chain without touching the factory.
 *
 * Deployment is permissionless and carries no privilege: an instance only ever accepts the
 * receiver hook from the token it was constructed with, so deploying one for a token grants
 * nothing to the deployer. There is deliberately no owner, no allowlist, and nothing to revoke —
 * an instance's binding is fixed in immutable state at construction.
 */
contract ConfidentialDecoyTransferFactory {
    /// @dev Emitted when the instance serving `token` is deployed at `decoy`.
    event ConfidentialDecoyTransferCreated(address indexed token, address decoy);

    /**
     * @dev Returns the instance serving `token`, deploying it on first call.
     *
     * Idempotent: a second call returns the existing instance rather than reverting, so callers
     * do not have to check first.
     */
    function create(IERC7984 token) external returns (ConfidentialDecoyTransfer) {
        address predicted = predict(token);
        if (predicted.code.length != 0) {
            return ConfidentialDecoyTransfer(predicted);
        }

        ConfidentialDecoyTransfer decoy = new ConfidentialDecoyTransfer{salt: _salt(token)}(token);
        emit ConfidentialDecoyTransferCreated(address(token), address(decoy));
        return decoy;
    }

    /// @dev Address the instance for `token` has, or will have. Deployed only if it has code.
    function predict(IERC7984 token) public view returns (address) {
        return Create2.computeAddress(
            _salt(token), keccak256(abi.encodePacked(type(ConfidentialDecoyTransfer).creationCode, abi.encode(token)))
        );
    }

    /// @dev True once the instance for `token` exists.
    function isDeployed(IERC7984 token) external view returns (bool) {
        return predict(token).code.length != 0;
    }

    function _salt(IERC7984 token) private pure returns (bytes32) {
        return bytes32(uint256(uint160(address(token))));
    }
}
