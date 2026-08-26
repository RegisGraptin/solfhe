// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FhevmTest} from "forge-fhevm/FhevmTest.sol";
import {euint32, externalEuint32} from "encrypted-types/EncryptedTypes.sol";

import {FHECounter} from "../src/FHECounter.sol";

contract FHECounterTest is FhevmTest {
    uint256 internal constant ALICE_PK = 0xA11CE;

    FHECounter internal counter;
    address internal alice;

    function setUp() public override {
        super.setUp();
        alice = vm.addr(ALICE_PK);
        counter = new FHECounter();
    }

    function test_countIsUninitializedAfterDeployment() public view {
        // A handle of bytes32(0) means the encrypted count was never written to.
        assertEq(euint32.unwrap(counter.getCount()), bytes32(0));
    }

    function test_incrementByOne() public {
        assertEq(euint32.unwrap(counter.getCount()), bytes32(0));

        (externalEuint32 one, bytes memory proof) = encryptUint32(1, alice, address(counter));
        vm.prank(alice);
        counter.increment(one, proof);

        // Full user-facing flow: persistent ACL check + EIP-712 signature, which is
        // what proves `FHE.allow(_count, msg.sender)` actually took effect.
        bytes memory signature = signUserDecrypt(ALICE_PK, address(counter));
        uint256 clearCount = userDecrypt(euint32.unwrap(counter.getCount()), alice, address(counter), signature);

        assertEq(clearCount, 1);
    }

    function test_decrementByOne() public {
        (externalEuint32 one, bytes memory proof) = encryptUint32(1, alice, address(counter));

        vm.prank(alice);
        counter.increment(one, proof);

        // Re-encrypt: an input proof is bound to a single verification.
        (externalEuint32 oneAgain, bytes memory proofAgain) = encryptUint32(1, alice, address(counter));
        vm.prank(alice);
        counter.decrement(oneAgain, proofAgain);

        assertEq(decrypt(counter.getCount()), 0);
    }
}
