// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {FheType} from "@fhevm/solidity/lib/FheType.sol";

/**
 * @title FheHandle
 *
 * @dev Reads the metadata the FHEVM embeds in every ciphertext handle.
 *
 * Handle layout (32 bytes): bytes 0-29 identify the ciphertext, byte 30 is the {FheType},
 * byte 31 is the handle format version. This mirrors `_typeOf` in the FHEVMExecutor.
 *
 * IMPORTANT: the handle representation is an internal detail of the FHEVM and may change in a
 * future version. The byte offsets below must be checked against the version of the fhevm
 * Solidity library and FHEVMExecutor in use before relying on this library.
 *
 * Use this when a contract accepts an already-existing handle instead of a fresh encrypted
 * input. `verifyInput` enforces the type of a fresh input against its proof, but nothing checks
 * the type of a raw handle: the ACL is type-agnostic and `euintX.wrap` is only a Solidity label.
 * Without such a check, a handle of another type reaches the FHE operators, which accept several
 * types for the same opcode and compute with semantics the caller did not intend.
 */
library FheHandle {
    /// @dev Position of the type byte in a handle.
    uint256 private constant TYPE_BYTE = 30;

    /// @dev Position of the version byte in a handle.
    uint256 private constant VERSION_BYTE = 31;

    /// @dev Returns the FHE type encoded in `handle`.
    function typeOf(bytes32 handle) internal pure returns (FheType) {
        return FheType(uint8(handle[TYPE_BYTE]));
    }

    /// @dev Returns the handle format version encoded in `handle`.
    function versionOf(bytes32 handle) internal pure returns (uint8) {
        return uint8(handle[VERSION_BYTE]);
    }

    function isEbool(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Bool;
    }

    function isEuint8(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Uint8;
    }

    function isEuint16(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Uint16;
    }

    function isEuint32(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Uint32;
    }

    function isEuint64(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Uint64;
    }

    function isEuint128(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Uint128;
    }

    function isEaddress(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Uint160;
    }

    function isEuint256(bytes32 handle) internal pure returns (bool) {
        return typeOf(handle) == FheType.Uint256;
    }
}
