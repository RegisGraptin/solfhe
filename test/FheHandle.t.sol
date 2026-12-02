// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {TestFhevm} from "@fhevm/forge/TestFhevm.sol";
import {FheType} from "@fhevm/solidity/lib/FheType.sol";
import {
    externalEbool,
    externalEuint8,
    externalEuint16,
    externalEuint32,
    externalEuint64,
    externalEuint128,
    externalEuint256,
    externalEaddress
} from "encrypted-types/EncryptedTypes.sol";

import {FheHandle} from "../src/libraries/FheHandle.sol";

contract FheHandleTest is TestFhevm {
    address internal user = makeAddr("user");
    address internal target = makeAddr("target");

    function _handles() internal returns (bytes32[8] memory h) {
        (externalEbool b,) = encryptBool(true, target, user);
        (externalEuint8 u8,) = encryptUint8(1, target, user);
        (externalEuint16 u16,) = encryptUint16(1, target, user);
        (externalEuint32 u32,) = encryptUint32(1, target, user);
        (externalEuint64 u64,) = encryptUint64(1, target, user);
        (externalEuint128 u128,) = encryptUint128(1, target, user);
        (externalEaddress a,) = encryptAddress(user, target, user);
        (externalEuint256 u256,) = encryptUint256(1, target, user);

        h[0] = externalEbool.unwrap(b);
        h[1] = externalEuint8.unwrap(u8);
        h[2] = externalEuint16.unwrap(u16);
        h[3] = externalEuint32.unwrap(u32);
        h[4] = externalEuint64.unwrap(u64);
        h[5] = externalEuint128.unwrap(u128);
        h[6] = externalEaddress.unwrap(a);
        h[7] = externalEuint256.unwrap(u256);
    }

    function test_typeOfMatchesEncodedType() public {
        bytes32[8] memory h = _handles();

        assertEq(uint8(FheHandle.typeOf(h[0])), uint8(FheType.Bool));
        assertEq(uint8(FheHandle.typeOf(h[1])), uint8(FheType.Uint8));
        assertEq(uint8(FheHandle.typeOf(h[2])), uint8(FheType.Uint16));
        assertEq(uint8(FheHandle.typeOf(h[3])), uint8(FheType.Uint32));
        assertEq(uint8(FheHandle.typeOf(h[4])), uint8(FheType.Uint64));
        assertEq(uint8(FheHandle.typeOf(h[5])), uint8(FheType.Uint128));
        assertEq(uint8(FheHandle.typeOf(h[6])), uint8(FheType.Uint160));
        assertEq(uint8(FheHandle.typeOf(h[7])), uint8(FheType.Uint256));
    }

    /// @dev Each predicate is true for exactly one of the eight handles.
    function test_eachPredicateMatchesExactlyItsType() public {
        bytes32[8] memory h = _handles();

        for (uint256 i = 0; i < h.length; ++i) {
            assertEq(FheHandle.isEbool(h[i]), i == 0, "isEbool");
            assertEq(FheHandle.isEuint8(h[i]), i == 1, "isEuint8");
            assertEq(FheHandle.isEuint16(h[i]), i == 2, "isEuint16");
            assertEq(FheHandle.isEuint32(h[i]), i == 3, "isEuint32");
            assertEq(FheHandle.isEuint64(h[i]), i == 4, "isEuint64");
            assertEq(FheHandle.isEuint128(h[i]), i == 5, "isEuint128");
            assertEq(FheHandle.isEaddress(h[i]), i == 6, "isEaddress");
            assertEq(FheHandle.isEuint256(h[i]), i == 7, "isEuint256");
        }
    }

    /// @dev Every handle the host contracts produce today carries format version 0.
    function test_versionOfMatchesHostHandleVersion() public {
        bytes32[8] memory h = _handles();

        for (uint256 i = 0; i < h.length; ++i) {
            assertEq(FheHandle.versionOf(h[i]), 0, "version byte");
        }
    }

    /// @dev A zero handle is uninitialized, not a bool. Callers must check initialization first.
    function test_zeroHandleReadsAsBool() public pure {
        assertTrue(FheHandle.isEbool(bytes32(0)));
    }
}
