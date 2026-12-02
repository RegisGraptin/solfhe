// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {TestFhevm} from "@fhevm/forge/TestFhevm.sol";
import {FhevmHCUMeter} from "@fhevm/forge/FhevmVm.sol";
import {ICleartextACL, ACL_ADDRESS} from "@fhevm/forge/_host/ForgeFhevmDeploy.sol";
import {
    eaddress,
    euint64,
    externalEaddress,
    externalEbool,
    externalEuint8,
    externalEuint16,
    externalEuint32,
    externalEuint64,
    externalEuint128,
    externalEuint256
} from "encrypted-types/EncryptedTypes.sol";
import {IERC7984} from "@openzeppelin/confidential-contracts/interfaces/IERC7984.sol";

import {ConfidentialNotePool} from "../src/token/ConfidentialNotePool.sol";
import {IConfidentialNotePool} from "../src/token/interfaces/IConfidentialNotePool.sol";
import {ERC7984TestToken} from "./mocks/DecoyTestMocks.sol";

contract ConfidentialNotePoolTest is TestFhevm {
    uint64 internal constant MINT = 1000;
    uint64 internal constant SEND = 100;

    /// @dev `InputVerifier.InvalidSigner(address)`. The recovered address is not predictable, so
    /// tests on proof binding match the selector only.
    bytes4 internal constant INVALID_SIGNER = bytes4(keccak256("InvalidSigner(address)"));

    /// @dev `FHEVMExecutor.InvalidType()`.
    bytes4 internal constant INVALID_TYPE = bytes4(keccak256("InvalidType()"));

    /// @dev The ACL of the local FHEVM stack that {TestFhevm} deploys.
    ICleartextACL internal constant _acl = ICleartextACL(ACL_ADDRESS);

    ConfidentialNotePool internal pool;
    ERC7984TestToken internal token;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");
    address internal dave = makeAddr("dave");
    address internal keeper = makeAddr("keeper");

    function setUp() public override {
        super.setUp();

        token = new ERC7984TestToken("Test", "TST", "");
        pool = new ConfidentialNotePool(token);

        _mint(token, alice, MINT);
        _mint(token, carol, MINT);
    }

    // ----- helpers -----

    function _mint(ERC7984TestToken tok, address to, uint64 value) internal {
        (externalEuint64 amount, bytes memory proof) = encryptUint64(value, address(tok), address(this));
        tok.mint(to, amount, proof);
    }

    /// @dev Deposits a note of `value` from `sender` for `recipient`, and returns its id.
    function _deposit(address sender, address recipient, uint64 value) internal returns (uint256 noteId) {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(value, address(token), sender);
        // The recipient is bound to the pool and to the holder, not to the token.
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(recipient, address(pool), sender);

        noteId = pool.totalNotes();

        vm.prank(sender);
        token.confidentialTransferAndCall(address(pool), amount, amountProof, abi.encode(eRecipient, recipientProof));
    }

    /// @dev Has the keeper claim over `noteIds` for `recipient`, and returns the decrypted amount claimed.
    function _claim(address recipient, uint256[] memory noteIds) internal returns (uint64) {
        vm.prank(keeper);
        return plaintextOf(pool.claim(recipient, noteIds));
    }

    function _ids(uint256 a, uint256 b) internal pure returns (uint256[] memory noteIds) {
        noteIds = new uint256[](2);
        noteIds[0] = a;
        noteIds[1] = b;
    }

    /// @dev The ids `0` to `count - 1`.
    function _firstIds(uint256 count) internal pure returns (uint256[] memory noteIds) {
        noteIds = new uint256[](count);
        for (uint256 i = 0; i < count; ++i) {
            noteIds[i] = i;
        }
    }

    function _remaining(uint256 noteId) internal returns (uint64) {
        return plaintextOf(pool.getNote(noteId).eRemaining);
    }

    /// @dev An account that never received anything has no balance handle, which reads as zero.
    function _balance(address account) internal returns (uint64) {
        euint64 eBalance = token.confidentialBalanceOf(account);
        return euint64.unwrap(eBalance) == bytes32(0) ? 0 : plaintextOf(eBalance);
    }

    /// @dev Sends alice's deposit with `data`, expecting `expectedRevert`.
    function _expectDepositRejected(bytes memory data, bytes4 expectedRevert) internal {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), alice);

        vm.prank(alice);
        vm.expectPartialRevert(expectedRevert);
        token.confidentialTransferAndCall(address(pool), amount, amountProof, data);
    }

    // ----- deposit -----

    function test_depositCreatesNote() public {
        uint256 noteId = _deposit(alice, bob, SEND);

        IConfidentialNotePool.Note memory note = pool.getNote(noteId);

        assertEq(noteId, 0);
        assertEq(pool.totalNotes(), 1);
        assertEq(note.sender, alice);
        assertEq(plaintextOf(note.eRecipient), bob);
        assertEq(plaintextOf(note.eRemaining), SEND);

        assertEq(_balance(address(pool)), SEND, "the pool holds the note");
        assertEq(_balance(alice), MINT - SEND);
        assertEq(_balance(bob), 0, "nothing reaches the recipient before a claim");
    }

    /// @dev The sender must be able to read back the note it created.
    function test_senderCanDecryptItsNote() public {
        uint256 noteId = _deposit(alice, bob, SEND);
        IConfidentialNotePool.Note memory note = pool.getNote(noteId);

        assertTrue(
            _acl.persistAllowed(eaddress.unwrap(note.eRecipient), alice), "sender must keep access to the recipient"
        );
        assertTrue(_acl.persistAllowed(euint64.unwrap(note.eRemaining), alice), "sender must keep access to the amount");
    }

    function test_depositEmitsNoteCreated() public {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), alice);
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(bob, address(pool), alice);

        // The handles are not known in advance: only the indexed fields are matched.
        vm.expectEmit(true, true, false, false, address(pool));
        emit IConfidentialNotePool.NoteCreated(0, alice, eaddress.wrap(bytes32(0)), euint64.wrap(bytes32(0)));

        vm.prank(alice);
        token.confidentialTransferAndCall(address(pool), amount, amountProof, abi.encode(eRecipient, recipientProof));
    }

    /**
     * @dev ERC-7984 transfers are all-or-zero: sending more than the balance moves nothing into the
     * pool. The deposit still goes through and creates an empty note.
     */
    function test_insufficientBalanceCreatesEmptyNote() public {
        uint256 noteId = _deposit(alice, bob, MINT + 1);

        assertEq(_remaining(noteId), 0);
        assertEq(_balance(alice), MINT, "sender keeps the whole balance");
        assertEq(_balance(address(pool)), 0);
    }

    /// @dev A zero amount is a valid deposit: it creates an empty note.
    function test_zeroAmountIsAccepted() public {
        uint256 noteId = _deposit(alice, bob, 0);

        assertEq(_remaining(noteId), 0);
        assertEq(_balance(alice), MINT);
    }

    // ----- claim -----

    function test_onlyTheRecipientIsPaid() public {
        uint256 noteForBob = _deposit(alice, bob, SEND);
        uint256 noteForCarol = _deposit(alice, carol, 50);
        uint256[] memory noteIds = _ids(noteForBob, noteForCarol);

        assertEq(_claim(dave, noteIds), 0, "an outsider must claim nothing");
        assertEq(_remaining(noteForBob), SEND, "an outsider's claim must leave the notes intact");
        assertEq(_remaining(noteForCarol), 50);

        assertEq(_claim(bob, noteIds), SEND, "the recipient must claim its note");
        assertEq(_remaining(noteForBob), 0, "a claimed note must be cleared");
        assertEq(_remaining(noteForCarol), 50, "the other note must be left intact");

        assertEq(_balance(bob), SEND);
        assertEq(_balance(dave), 0);
        assertEq(_balance(address(pool)), 50, "the pool keeps only the unclaimed note");
    }

    /// @dev One claim collects every note of the set addressed to the recipient, whoever sent them.
    function test_claimAggregatesTheNotesOfTheRecipient() public {
        _deposit(alice, bob, SEND);
        _deposit(carol, dave, 70);
        _deposit(carol, bob, 30);
        _deposit(alice, bob, 5);

        assertEq(_claim(bob, _firstIds(4)), SEND + 30 + 5);

        assertEq(_balance(bob), SEND + 30 + 5);
        assertEq(_remaining(1), 70, "the note of another recipient must be left intact");
        assertEq(_balance(address(pool)), 70);
    }

    /// @dev Any subset of a set of notes can be addressed to the recipient: it gets exactly those.
    function testFuzz_claimPaysExactlyTheNotesOfTheRecipient(uint8 count, uint256 mine) public {
        count = uint8(bound(count, pool.MIN_NOTES(), 8));

        uint64 expected = 0;
        for (uint256 i = 0; i < count; ++i) {
            bool forBob = (mine >> i) & 1 == 1;
            uint64 value = uint64(i + 1);

            _deposit(alice, forBob ? bob : dave, value);
            if (forBob) expected += value;
        }

        assertEq(_claim(bob, _firstIds(count)), expected);

        assertEq(_balance(bob), expected);
        for (uint256 i = 0; i < count; ++i) {
            bool forBob = (mine >> i) & 1 == 1;
            assertEq(_remaining(i), forBob ? 0 : uint64(i + 1));
        }
    }

    function test_noteCannotBeClaimedTwice() public {
        uint256[] memory noteIds = _ids(_deposit(alice, bob, SEND), _deposit(alice, carol, 50));

        assertEq(_claim(bob, noteIds), SEND);
        assertEq(_claim(bob, noteIds), 0, "a second claim must pay nothing");

        assertEq(_balance(bob), SEND);
        assertEq(_balance(address(pool)), 50);
    }

    /**
     * @dev The on-chain footprint must not betray the outcome of a claim: every note of the set is
     * rewritten and the account always receives a transfer, whether a note paid or not.
     */
    function test_claimFootprintDoesNotDependOnTheOutcome() public {
        uint256[] memory noteIds = _ids(_deposit(alice, bob, SEND), _deposit(alice, carol, 50));

        euint64 eNote0Before = pool.getNote(0).eRemaining;
        euint64 eNote1Before = pool.getNote(1).eRemaining;

        // dave is paid by neither note.
        vm.prank(keeper);
        pool.claim(dave, noteIds);

        euint64 eNote0After = pool.getNote(0).eRemaining;
        euint64 eNote1After = pool.getNote(1).eRemaining;

        assertTrue(euint64.unwrap(eNote0After) != euint64.unwrap(eNote0Before), "every note must be rewritten");
        assertTrue(euint64.unwrap(eNote1After) != euint64.unwrap(eNote1Before), "every note must be rewritten");
        assertTrue(
            euint64.unwrap(token.confidentialBalanceOf(dave)) != bytes32(0),
            "the account must get a balance handle even when nothing was paid"
        );
    }

    /// @dev The recipient, and nobody else, must be able to check after the fact what it collected.
    function test_claimedAmountIsDecryptableByTheRecipientOnly() public {
        uint256[] memory noteIds = _ids(_deposit(alice, bob, SEND), _deposit(alice, carol, 50));

        vm.prank(keeper);
        euint64 eClaimed = pool.claim(bob, noteIds);

        assertTrue(_acl.persistAllowed(euint64.unwrap(eClaimed), bob));
        assertFalse(_acl.isAllowed(euint64.unwrap(eClaimed), keeper), "the caller learns nothing from a claim");
        assertFalse(_acl.persistAllowed(euint64.unwrap(eClaimed), alice), "the sender learns nothing from a claim");
    }

    /// @dev Claiming is permissionless: a keeper claims for the recipient and gets nothing for itself.
    function test_keeperCanClaimOnBehalfOfTheRecipient() public {
        uint256[] memory noteIds = _ids(_deposit(alice, bob, SEND), _deposit(alice, carol, 50));

        vm.expectEmit(true, false, false, false, address(pool));
        emit IConfidentialNotePool.NotesClaimed(bob, noteIds, euint64.wrap(bytes32(0)));

        vm.prank(keeper);
        pool.claim(bob, noteIds);

        assertEq(_balance(bob), SEND, "the recipient must be paid");
        assertEq(_balance(keeper), 0, "the caller must get nothing");
    }

    function test_recipientCanClaimForItself() public {
        uint256[] memory noteIds = _ids(_deposit(alice, bob, SEND), _deposit(alice, carol, 50));

        vm.prank(bob);
        pool.claim(bob, noteIds);

        assertEq(_balance(bob), SEND);
    }

    /**
     * @dev The largest accepted set runs under the real HCU limits of the host contracts. The
     * depth stays flat because the notes do not depend on each other.
     */
    function test_claimOverTheMaximumNumberOfNotesFitsTheHCULimits() public {
        uint256 count = pool.MAX_NOTES();
        uint64 expected = 0;
        for (uint256 i = 0; i < count; ++i) {
            bool forBob = i % 2 == 0;
            _deposit(i % 3 == 0 ? carol : alice, forBob ? bob : dave, 3);
            if (forBob) expected += 3;
        }

        assertEq(_claim(bob, _firstIds(count)), expected);

        FhevmHCUMeter memory hcu = lastHCU();
        assertLt(hcu.transaction, 20_000_000, "per-transaction HCU limit");
        assertLt(hcu.maxHandle, 5_000_000, "HCU depth limit");
    }

    // ----- claim validation -----

    function test_revertsOutsideNoteBounds() public {
        vm.expectRevert(
            abi.encodeWithSelector(IConfidentialNotePool.ConfidentialNotePool__InvalidNoteCount.selector, 0)
        );
        pool.claim(bob, new uint256[](0));

        vm.expectRevert(
            abi.encodeWithSelector(IConfidentialNotePool.ConfidentialNotePool__InvalidNoteCount.selector, 1)
        );
        pool.claim(bob, new uint256[](1));

        vm.expectRevert(
            abi.encodeWithSelector(IConfidentialNotePool.ConfidentialNotePool__InvalidNoteCount.selector, 61)
        );
        pool.claim(bob, new uint256[](61));
    }

    /**
     * @dev Caller-chosen ordering would be a covert channel: a client that always puts its own note
     * first leaks it through the list itself.
     */
    function test_revertsOnUnsortedNotes() public {
        _deposit(alice, bob, SEND);
        _deposit(alice, carol, 50);

        vm.expectRevert(IConfidentialNotePool.ConfidentialNotePool__NotesNotSorted.selector);
        pool.claim(bob, _ids(1, 0));
    }

    /// @dev A duplicate is `N` ids but fewer than `N` distinct notes — a smaller set than advertised.
    function test_revertsOnDuplicateNotes() public {
        _deposit(alice, bob, SEND);

        vm.expectRevert(IConfidentialNotePool.ConfidentialNotePool__NotesNotSorted.selector);
        pool.claim(bob, _ids(0, 0));
    }

    function test_revertsOnUnknownNote() public {
        _deposit(alice, bob, SEND);

        vm.expectRevert(abi.encodeWithSelector(IConfidentialNotePool.ConfidentialNotePool__UnknownNote.selector, 1));
        pool.claim(bob, _ids(0, 1));
    }

    // ----- cancel -----

    function test_senderCanCancelAnUnclaimedNote() public {
        uint256 noteId = _deposit(alice, bob, SEND);
        uint256 decoyId = _deposit(carol, dave, 50);

        vm.expectEmit(address(pool));
        emit IConfidentialNotePool.NoteCancelled(noteId);
        vm.prank(alice);
        pool.cancel(noteId);

        assertEq(_balance(alice), MINT, "sender must be made whole");
        assertEq(_remaining(noteId), 0);
        assertEq(_claim(bob, _ids(noteId, decoyId)), 0, "a cancelled note must pay nothing");
        assertEq(_balance(address(pool)), 50, "the other note must be left intact");
    }

    /// @dev Cancelling a note that was already claimed goes through and returns nothing.
    function test_cancelAfterClaimReturnsNothing() public {
        uint256 noteId = _deposit(alice, bob, SEND);
        uint256 decoyId = _deposit(carol, dave, 50);
        _claim(bob, _ids(noteId, decoyId));

        vm.prank(alice);
        pool.cancel(noteId);

        assertEq(_balance(alice), MINT - SEND);
        assertEq(_balance(bob), SEND);
        assertEq(_balance(address(pool)), 50);
    }

    function test_onlyTheSenderCanCancel() public {
        uint256 noteId = _deposit(alice, bob, SEND);

        vm.prank(bob);
        vm.expectRevert(
            abi.encodeWithSelector(IConfidentialNotePool.ConfidentialNotePool__NotNoteSender.selector, noteId, bob)
        );
        pool.cancel(noteId);
    }

    function test_cancelRevertsOnUnknownNote() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IConfidentialNotePool.ConfidentialNotePool__UnknownNote.selector, 0));
        pool.cancel(0);
    }

    // ----- operator flow -----

    /**
     * @dev An ERC-7984 operator can deposit on behalf of a holder. The amount proof is bound to the
     * operator (the caller), but the recipient proof is bound to the holder (`from`), who is the
     * sender of the note.
     */
    function test_operatorCanDepositOnBehalfOfHolder() public {
        vm.prank(alice);
        token.setOperator(dave, uint48(block.timestamp + 1 days));

        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), dave);
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(bob, address(pool), alice);

        vm.prank(dave);
        token.confidentialTransferFromAndCall(
            alice, address(pool), amount, amountProof, abi.encode(eRecipient, recipientProof)
        );

        assertEq(pool.getNote(0).sender, alice, "the holder, not the operator, is the sender of the note");
        assertEq(_remaining(0), SEND);
        assertEq(_balance(alice), MINT - SEND);
    }

    /// @dev The recipient must be encrypted for the holder, not for the operator. The natural client mistake.
    function test_revertsWhenOperatorUsesProofBoundToItself() public {
        vm.prank(alice);
        token.setOperator(dave, uint48(block.timestamp + 1 days));

        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), dave);
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(bob, address(pool), dave);

        vm.prank(dave);
        vm.expectPartialRevert(INVALID_SIGNER);
        token.confidentialTransferFromAndCall(
            alice, address(pool), amount, amountProof, abi.encode(eRecipient, recipientProof)
        );
    }

    // ----- deposit validation -----

    /// @dev The recipient must come with a proof: a handle alice already owns is not accepted without one.
    function test_revertsOnEmptyRecipientProof() public {
        (externalEaddress eRecipient,) = encryptAddress(bob, address(pool), alice);

        _expectDepositRejected(
            abi.encode(eRecipient, new bytes(0)), IConfidentialNotePool.ConfidentialNotePool__EmptyInputProof.selector
        );
    }

    /**
     * @dev The recipient is verified against the holder and the pool. A proof produced for the token
     * (the contract the client is actually talking to) is the natural mistake, and it must not go
     * through.
     */
    function test_revertsOnRecipientProofBoundToTheToken() public {
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(bob, address(token), alice);

        _expectDepositRejected(abi.encode(eRecipient, recipientProof), INVALID_SIGNER);
    }

    /// @dev A proof produced for someone else cannot be replayed by the sender.
    function test_revertsOnRecipientProofBoundToAnotherUser() public {
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(bob, address(pool), carol);

        _expectDepositRejected(abi.encode(eRecipient, recipientProof), INVALID_SIGNER);
    }

    /**
     * @dev The recipient must be an encrypted address. An input of any other encrypted type must be
     * rejected, even with a valid proof bound to the holder and the pool: nothing else checks the
     * type of a handle, and it would be compared with the accounts claimed for as if it were an address.
     */
    function test_revertsOnRecipientOfAnotherType() public {
        (externalEbool eBool, bytes memory boolProof) = encryptBool(true, address(pool), alice);
        _expectDepositRejected(abi.encode(eBool, boolProof), INVALID_TYPE);

        (externalEuint8 eUint8, bytes memory uint8Proof) = encryptUint8(1, address(pool), alice);
        _expectDepositRejected(abi.encode(eUint8, uint8Proof), INVALID_TYPE);

        (externalEuint16 eUint16, bytes memory uint16Proof) = encryptUint16(1, address(pool), alice);
        _expectDepositRejected(abi.encode(eUint16, uint16Proof), INVALID_TYPE);

        (externalEuint32 eUint32, bytes memory uint32Proof) = encryptUint32(1, address(pool), alice);
        _expectDepositRejected(abi.encode(eUint32, uint32Proof), INVALID_TYPE);

        (externalEuint64 eUint64, bytes memory uint64Proof) = encryptUint64(1, address(pool), alice);
        _expectDepositRejected(abi.encode(eUint64, uint64Proof), INVALID_TYPE);

        (externalEuint128 eUint128, bytes memory uint128Proof) = encryptUint128(1, address(pool), alice);
        _expectDepositRejected(abi.encode(eUint128, uint128Proof), INVALID_TYPE);

        // The closest type: wide enough to hold bob's address as a number.
        (externalEuint256 eUint256, bytes memory uint256Proof) =
            encryptUint256(uint256(uint160(bob)), address(pool), alice);
        _expectDepositRejected(abi.encode(eUint256, uint256Proof), INVALID_TYPE);

        assertEq(pool.totalNotes(), 0, "no note must be created");
    }

    // ----- token binding -----

    /// @dev Only the bound token can create notes: any other caller could record amounts it never moved.
    function test_revertsWhenCalledByAnotherToken() public {
        ERC7984TestToken other = new ERC7984TestToken("Other", "OTH", "");
        _mint(other, alice, MINT);

        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(other), alice);
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(bob, address(pool), alice);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IConfidentialNotePool.ConfidentialNotePool__UnauthorizedCaller.selector, address(other)
            )
        );
        other.confidentialTransferAndCall(address(pool), amount, amountProof, abi.encode(eRecipient, recipientProof));
    }

    function test_revertsWhenCalledDirectly() public {
        (externalEaddress eRecipient, bytes memory recipientProof) = encryptAddress(bob, address(pool), alice);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IConfidentialNotePool.ConfidentialNotePool__UnauthorizedCaller.selector, alice)
        );
        pool.onConfidentialTransferReceived(
            alice, alice, euint64.wrap(bytes32(0)), abi.encode(eRecipient, recipientProof)
        );
    }

    function test_rejectsZeroToken() public {
        vm.expectRevert(IConfidentialNotePool.ConfidentialNotePool__InvalidToken.selector);
        new ConfidentialNotePool(IERC7984(address(0)));
    }
}
