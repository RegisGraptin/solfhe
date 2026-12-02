// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {TestFhevm} from "@fhevm/forge/TestFhevm.sol";
import {ICleartextACL, ACL_ADDRESS} from "@fhevm/forge/_host/ForgeFhevmDeploy.sol";
import {
    euint8,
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
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IERC7984} from "@openzeppelin/confidential-contracts/interfaces/IERC7984.sol";

import {ConfidentialDecoyTransfer} from "../src/token/ConfidentialDecoyTransfer.sol";
import {ConfidentialDecoyTransferFactory} from "../src/token/ConfidentialDecoyTransferFactory.sol";
import {IConfidentialDecoyTransfer} from "../src/token/interfaces/IConfidentialDecoyTransfer.sol";
import {ERC7984TestToken, ReentrantToken} from "./mocks/DecoyTestMocks.sol";

contract ConfidentialDecoyTransferTest is TestFhevm {
    uint256 internal constant ALICE_PK = 0xA11CE;
    uint64 internal constant MINT = 1000;
    uint64 internal constant SEND = 100;

    /// @dev `InputVerifier.InvalidSigner(address)`. The recovered address is not predictable, so
    /// tests on proof binding match the selector only.
    bytes4 internal constant INVALID_SIGNER = bytes4(keccak256("InvalidSigner(address)"));

    /// @dev `FHEVMExecutor.InvalidType()`.
    bytes4 internal constant INVALID_TYPE = bytes4(keccak256("InvalidType()"));

    /// @dev The ACL of the local FHEVM stack that {TestFhevm} deploys.
    ICleartextACL internal constant _acl = ICleartextACL(ACL_ADDRESS);

    ConfidentialDecoyTransferFactory internal factory;
    ConfidentialDecoyTransfer internal decoy;
    ERC7984TestToken internal token;

    address internal alice;
    address[] internal recipients;

    function setUp() public override {
        super.setUp();

        // {_lastExecution} reads the hook's event back from the recorded logs.
        vm.recordLogs();

        alice = vm.addr(ALICE_PK);
        factory = new ConfidentialDecoyTransferFactory();
        token = new ERC7984TestToken("Test", "TST", "");
        decoy = factory.create(token);

        recipients = _recipientSet("r", 3);

        _mint(token, alice, MINT);
    }

    // ----- helpers -----

    /**
     * @dev `n` distinct recipients in the strictly ascending order the contract requires.
     *
     * NOTE: the sort is not cosmetic — `makeAddr` output is in no particular order, and an
     * unsorted list is rejected outright.
     */
    function _recipientSet(string memory salt, uint256 n) internal returns (address[] memory addrs) {
        addrs = new address[](n);
        for (uint256 i = 0; i < n; ++i) {
            addrs[i] = makeAddr(string.concat(salt, vm.toString(i)));
        }

        // Insertion sort; at most sixteen elements, clarity over speed.
        for (uint256 i = 1; i < n; ++i) {
            address key = addrs[i];
            uint256 j = i;
            while (j > 0 && addrs[j - 1] > key) {
                addrs[j] = addrs[j - 1];
                --j;
            }
            addrs[j] = key;
        }
    }

    function _mint(ERC7984TestToken tok, address to, uint64 value) internal {
        (externalEuint64 amount, bytes memory proof) = encryptUint64(value, address(tok), address(this));
        tok.mint(to, amount, proof);
    }

    /// @dev Runs the full transfer-and-call flow with `realIndex` as the encrypted selection.
    function _fanOut(uint8 realIndex) internal {
        _fanOutOn(token, decoy, recipients, realIndex, SEND);
    }

    function _fanOutOn(
        ERC7984TestToken tok,
        ConfidentialDecoyTransfer target,
        address[] memory recips,
        uint8 realIndex,
        uint64 value
    ) internal {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(value, address(tok), alice);
        // The index is bound to the decoy instance and to the holder, not to the token.
        (externalEuint8 index, bytes memory indexProof) = encryptUint8(realIndex, address(target), alice);

        vm.prank(alice);
        tok.confidentialTransferAndCall(address(target), amount, amountProof, abi.encode(recips, index, indexProof));
    }

    /// @dev An account that never received anything has no balance handle, which reads as zero.
    function _balance(ERC7984TestToken tok, address account) internal returns (uint64) {
        euint64 eBalance = tok.confidentialBalanceOf(account);
        return euint64.unwrap(eBalance) == bytes32(0) ? 0 : plaintextOf(eBalance);
    }

    function _balance(address account) internal returns (uint64) {
        return _balance(token, account);
    }

    /**
     * @dev Returns the last {ConfidentialDecoyTransferExecuted} emitted by `decoy`.
     *
     * NOTE: reading the recorded logs consumes them, so call this once per fan-out.
     */
    function _lastExecution()
        internal
        view
        returns (address from, address[] memory recips, euint8 eIndex, euint64 eDistributed)
    {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 topic = IConfidentialDecoyTransfer.ConfidentialDecoyTransferExecuted.selector;

        for (uint256 i = logs.length; i > 0; --i) {
            Vm.Log memory entry = logs[i - 1];
            if (entry.emitter == address(decoy) && entry.topics[0] == topic) {
                from = address(uint160(uint256(entry.topics[1])));
                (recips, eIndex, eDistributed) = abi.decode(entry.data, (address[], euint8, euint64));
                return (from, recips, eIndex, eDistributed);
            }
        }

        revert("ConfidentialDecoyTransferExecuted was not emitted");
    }

    /// @dev Sends `recips` from alice, expecting `expectedRevert`.
    function _expectRejected(address[] memory recips, bytes memory expectedRevert) internal {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), alice);
        (externalEuint8 index, bytes memory indexProof) = encryptUint8(0, address(decoy), alice);

        vm.prank(alice);
        vm.expectRevert(expectedRevert);
        token.confidentialTransferAndCall(address(decoy), amount, amountProof, abi.encode(recips, index, indexProof));
    }

    /// @dev Sends with an index proof that was produced for `user` and `contractAddr` instead of alice and the decoy.
    function _sendWithMisboundProof(address user, address contractAddr) internal {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), alice);
        (externalEuint8 index, bytes memory indexProof) = encryptUint8(0, contractAddr, user);

        vm.prank(alice);
        vm.expectPartialRevert(INVALID_SIGNER);
        token.confidentialTransferAndCall(
            address(decoy), amount, amountProof, abi.encode(recipients, index, indexProof)
        );
    }

    /// @dev Sends alice's transfer with `index` and `indexProof` as the encrypted index, expecting `expectedRevert`.
    function _expectIndexRejected(bytes32 index, bytes memory indexProof, bytes4 expectedRevert) internal {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), alice);

        vm.prank(alice);
        vm.expectPartialRevert(expectedRevert);
        token.confidentialTransferAndCall(
            address(decoy), amount, amountProof, abi.encode(recipients, index, indexProof)
        );
    }

    // ----- fan-out behaviour -----

    function test_onlyTheSelectedRecipientIsPaid() public {
        _fanOut(1);

        assertEq(_balance(recipients[0]), 0, "decoy 0 must receive nothing");
        assertEq(_balance(recipients[1]), SEND, "real recipient must receive the amount");
        assertEq(_balance(recipients[2]), 0, "decoy 2 must receive nothing");

        assertEq(_balance(alice), MINT - SEND);
        assertEq(_balance(address(decoy)), 0, "decoy contract must not retain funds");
    }

    /**
     * @dev The selection is the only thing that changes, for any list size the contract accepts.
     * An index addressing no recipient must return the funds rather than stranding them.
     *
     * Sixteen recipients run under the real HCU limits of the host contracts, which is what
     * `MAX_RECIPIENTS` is bounded by.
     */
    function testFuzz_onlyTheSelectedIndexIsPaid(uint8 realIndex, uint8 count) public {
        count = uint8(bound(count, decoy.MIN_RECIPIENTS(), decoy.MAX_RECIPIENTS()));
        address[] memory recips = _recipientSet("fuzz", count);

        _fanOutOn(token, decoy, recips, realIndex, SEND);

        for (uint256 i = 0; i < count; ++i) {
            assertEq(_balance(recips[i]), i == realIndex ? SEND : 0);
        }

        bool delivered = realIndex < count;
        assertEq(_balance(alice), delivered ? MINT - SEND : MINT, "sender must be charged only on delivery");
        assertEq(_balance(address(decoy)), 0, "decoy contract must not retain funds");
    }

    /// @dev An index addressing no recipient must return the funds rather than stranding them.
    function test_outOfRangeIndexRefundsSender() public {
        _fanOut(7);

        for (uint256 i = 0; i < recipients.length; ++i) {
            assertEq(_balance(recipients[i]), 0);
        }
        assertEq(_balance(alice), MINT, "sender must be made whole");
        assertEq(_balance(address(decoy)), 0, "decoy contract must not retain funds");
    }

    /// @dev Repeated fan-outs from the same sender compose: balances add up and nothing is stranded.
    function test_repeatedFanOutsAccumulate() public {
        _fanOut(1);
        _fanOut(0);
        _fanOut(1);

        assertEq(_balance(recipients[0]), SEND);
        assertEq(_balance(recipients[1]), 2 * SEND);
        assertEq(_balance(recipients[2]), 0);
        assertEq(_balance(alice), MINT - 3 * SEND);
        assertEq(_balance(address(decoy)), 0);
    }

    /**
     * @dev ERC-7984 transfers are all-or-zero: sending more than the balance moves nothing into the
     * hook, so every leg carries zero and the sender's balance is untouched. The contract relies on
     * this (see its NatSpec), so the end-to-end behaviour is pinned here.
     */
    function test_insufficientBalanceMovesNothing() public {
        _fanOutOn(token, decoy, recipients, 1, MINT + 1);
        (,,, euint64 eDistributed) = _lastExecution();

        assertEq(plaintextOf(eDistributed), 0, "nothing was delivered");
        for (uint256 i = 0; i < recipients.length; ++i) {
            assertEq(_balance(recipients[i]), 0);
        }
        assertEq(_balance(alice), MINT, "sender keeps the whole balance");
        assertEq(_balance(address(decoy)), 0);
    }

    /// @dev A zero amount is a valid transfer: it goes through and moves nothing.
    function test_zeroAmountIsAccepted() public {
        _fanOutOn(token, decoy, recipients, 1, 0);
        (,, euint8 eIndex, euint64 eDistributed) = _lastExecution();

        assertEq(plaintextOf(eIndex), 1, "the index is still reported to the sender");
        assertEq(plaintextOf(eDistributed), 0, "nothing was delivered");
        for (uint256 i = 0; i < recipients.length; ++i) {
            assertEq(_balance(recipients[i]), 0);
        }
        assertEq(_balance(alice), MINT, "sender keeps the whole balance");
        assertEq(_balance(address(decoy)), 0);
    }

    /// @dev Deploys an independent token, its own instance, and fresh recipients.
    function _freshFixture(string memory salt)
        internal
        returns (ERC7984TestToken tok, ConfidentialDecoyTransfer target, address[] memory recips)
    {
        tok = new ERC7984TestToken("Test", "TST", "");
        target = factory.create(tok);
        _mint(tok, alice, MINT);

        recips = _recipientSet(salt, 3);
    }

    /**
     * @dev The on-chain footprint must not betray the selection: every recipient's balance handle
     * has to be rewritten, whichever one was actually paid. If only the real recipient's handle
     * changed, the encrypted amounts would be pointless — the payee would be readable off the
     * state diff.
     *
     * NOTE: gas is deliberately not asserted equal here. Under the test stack the cleartext
     * database and ACL storage grow as a test proceeds, so a gas assertion would measure the
     * harness, not the contract.
     */
    function test_allRecipientHandlesChangeRegardlessOfSelection() public {
        (ERC7984TestToken tokenA, ConfidentialDecoyTransfer decoyA, address[] memory recipientsA) = _freshFixture("a");
        (ERC7984TestToken tokenB, ConfidentialDecoyTransfer decoyB, address[] memory recipientsB) = _freshFixture("b");

        _fanOutOn(tokenA, decoyA, recipientsA, 0, SEND);
        _fanOutOn(tokenB, decoyB, recipientsB, 2, SEND);

        for (uint256 i = 0; i < 3; ++i) {
            assertTrue(
                euint64.unwrap(tokenA.confidentialBalanceOf(recipientsA[i])) != bytes32(0),
                "every recipient must get a handle when index 0 is paid"
            );
            assertTrue(
                euint64.unwrap(tokenB.confidentialBalanceOf(recipientsB[i])) != bytes32(0),
                "every recipient must get a handle when index 2 is paid"
            );
        }
    }

    // ----- audit trail -----

    /// @dev The sender must be able to check, after the fact, which index was used and that the amount landed.
    function test_emitsOutcomeDecryptableBySender() public {
        _fanOut(1);
        (address from, address[] memory recips, euint8 eIndex, euint64 eDistributed) = _lastExecution();

        assertEq(from, alice);
        assertEq(recips, recipients);
        assertTrue(_acl.persistAllowed(euint8.unwrap(eIndex), alice), "sender must keep access to the index");
        assertTrue(_acl.persistAllowed(euint64.unwrap(eDistributed), alice), "sender must keep access to the outcome");

        assertEq(plaintextOf(eIndex), 1);
        assertEq(plaintextOf(eDistributed), SEND);
    }

    /// @dev A bounced transfer is reported as zero delivered, so the sender can tell it from a success.
    function test_reportsZeroDeliveredWhenIndexIsOutOfRange() public {
        _fanOut(7);
        (,, euint8 eIndex, euint64 eDistributed) = _lastExecution();

        assertEq(plaintextOf(eIndex), 7);
        assertEq(plaintextOf(eDistributed), 0);
    }

    // ----- operator flow -----

    /**
     * @dev An ERC-7984 operator can fan out on behalf of a holder. The amount proof is bound to the
     * operator (the caller), but the index proof is bound to the holder (`from`), who also gets the
     * audit handles.
     */
    function test_operatorCanFanOutOnBehalfOfHolder() public {
        address bob = makeAddr("bob");
        vm.prank(alice);
        token.setOperator(bob, uint48(block.timestamp + 1 days));

        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), bob);
        (externalEuint8 index, bytes memory indexProof) = encryptUint8(2, address(decoy), alice);

        vm.prank(bob);
        token.confidentialTransferFromAndCall(
            alice, address(decoy), amount, amountProof, abi.encode(recipients, index, indexProof)
        );
        (address from,, euint8 eIndex, euint64 eDistributed) = _lastExecution();

        assertEq(from, alice, "the holder, not the operator, is the audited party");
        assertTrue(_acl.persistAllowed(euint8.unwrap(eIndex), alice));
        assertTrue(_acl.persistAllowed(euint64.unwrap(eDistributed), alice));

        assertEq(_balance(recipients[2]), SEND);
        assertEq(_balance(alice), MINT - SEND);
        assertEq(_balance(bob), 0);
    }

    /// @dev The index must be encrypted for the holder, not for the operator. The natural client mistake.
    function test_revertsWhenOperatorUsesProofBoundToItself() public {
        address bob = makeAddr("bob");
        vm.prank(alice);
        token.setOperator(bob, uint48(block.timestamp + 1 days));

        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), bob);
        (externalEuint8 index, bytes memory indexProof) = encryptUint8(2, address(decoy), bob);

        vm.prank(bob);
        vm.expectPartialRevert(INVALID_SIGNER);
        token.confidentialTransferFromAndCall(
            alice, address(decoy), amount, amountProof, abi.encode(recipients, index, indexProof)
        );
    }

    /**
     * @dev The shared-operator attack: `bob` operates for both alice and carol. Carol takes the
     * index alice encrypted, which is public in calldata, and has the shared operator fan out her
     * own funds with it, so that she would be allowed to decrypt it. The binding to `from` must
     * stop it.
     */
    function test_revertsWhenHolderIndexIsReusedForAnotherHolder() public {
        address bob = makeAddr("bob");
        address carol = makeAddr("carol");
        _mint(token, carol, MINT);

        vm.prank(alice);
        token.setOperator(bob, uint48(block.timestamp + 1 days));
        vm.prank(carol);
        token.setOperator(bob, uint48(block.timestamp + 1 days));

        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), bob);
        (externalEuint8 aliceIndex, bytes memory aliceIndexProof) = encryptUint8(2, address(decoy), alice);

        vm.prank(bob);
        vm.expectPartialRevert(INVALID_SIGNER);
        token.confidentialTransferFromAndCall(
            carol, address(decoy), amount, amountProof, abi.encode(recipients, aliceIndex, aliceIndexProof)
        );
    }

    // ----- token binding -----

    /**
     * @dev An instance must serve only the token it was built for. This is the confidentiality
     * boundary: the caller receives transient ACL access to every leg, and transient access is
     * enough to mark a handle publicly decryptable.
     */
    function test_revertsWhenCalledByAnotherToken() public {
        ERC7984TestToken other = new ERC7984TestToken("Other", "OTH", "");
        _mint(other, alice, MINT);

        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(other), alice);
        (externalEuint8 index, bytes memory indexProof) = encryptUint8(0, address(decoy), alice);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__UnauthorizedCaller.selector, address(other)
            )
        );
        other.confidentialTransferAndCall(
            address(decoy), amount, amountProof, abi.encode(recipients, index, indexProof)
        );
    }

    function test_revertsWhenCalledDirectly() public {
        (externalEuint8 index, bytes memory indexProof) = encryptUint8(0, address(decoy), alice);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__UnauthorizedCaller.selector, alice
            )
        );
        decoy.onConfidentialTransferReceived(
            alice, alice, euint64.wrap(bytes32(0)), abi.encode(recipients, index, indexProof)
        );
    }

    /**
     * @dev The hook calls the token once per recipient while it is still running. A token that
     * re-enters from `confidentialTransfer` is the one caller the binding check cannot stop, since
     * it *is* the bound token. The reentrancy guard must.
     */
    function test_revertsWhenBoundTokenReenters() public {
        ReentrantToken evil = new ReentrantToken();
        ConfidentialDecoyTransfer target = factory.create(IERC7984(address(evil)));

        (externalEuint8 index, bytes memory indexProof) = encryptUint8(0, address(target), alice);

        vm.prank(alice);
        vm.expectRevert(ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
        evil.attack(target, alice, abi.encode(recipients, index, indexProof));
    }

    // ----- factory -----

    function test_factoryBindsInstanceToItsToken() public view {
        assertEq(address(decoy.token()), address(token));
        assertEq(factory.predict(token), address(decoy), "predicted address must match the deployment");
        assertTrue(factory.isDeployed(token));
    }

    function test_factoryIsIdempotent() public {
        assertEq(address(factory.create(token)), address(decoy), "second create must reuse the instance");
    }

    function test_factoryGivesEachTokenItsOwnInstance() public {
        ERC7984TestToken other = new ERC7984TestToken("Other", "OTH", "");
        assertTrue(address(factory.create(other)) != address(decoy));
    }

    function test_predictIsKnownBeforeDeployment() public {
        ERC7984TestToken other = new ERC7984TestToken("Other", "OTH", "");

        address predicted = factory.predict(other);
        assertFalse(factory.isDeployed(other));
        assertEq(address(factory.create(other)), predicted);
    }

    /// @dev The zero address is not a token. The constructor's revert must surface through `create`.
    function test_factoryRejectsZeroToken() public {
        vm.expectRevert(IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__InvalidToken.selector);
        factory.create(IERC7984(address(0)));
    }

    function test_factoryEmitsOnFirstDeploymentOnly() public {
        ERC7984TestToken other = new ERC7984TestToken("Other", "OTH", "");
        address predicted = factory.predict(other);

        vm.expectEmit(address(factory));
        emit ConfidentialDecoyTransferFactory.ConfidentialDecoyTransferCreated(address(other), predicted);
        factory.create(other);

        vm.getRecordedLogs();
        factory.create(other);
        assertEq(vm.getRecordedLogs().length, 0, "a repeat create must be silent");
    }

    // ----- validation -----

    function test_revertsOutsideRecipientBounds() public {
        _expectRejected(
            _recipientSet("none", 0),
            abi.encodeWithSelector(
                IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__InvalidRecipientCount.selector, 0
            )
        );
        _expectRejected(
            _recipientSet("one", 1),
            abi.encodeWithSelector(
                IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__InvalidRecipientCount.selector, 1
            )
        );
        _expectRejected(
            _recipientSet("many", 17),
            abi.encodeWithSelector(
                IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__InvalidRecipientCount.selector, 17
            )
        );
    }

    /**
     * @dev Caller-chosen ordering would be a covert channel: a client that always puts the real
     * recipient first leaks the payee through the list itself, whatever the index encrypts.
     */
    function test_revertsOnUnsortedRecipients() public {
        address[] memory unsorted = new address[](3);
        unsorted[0] = recipients[1];
        unsorted[1] = recipients[0];
        unsorted[2] = recipients[2];

        _expectRejected(
            unsorted,
            abi.encodeWithSelector(IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__RecipientsNotSorted.selector)
        );
    }

    /// @dev A duplicate is `N` addresses but fewer than `N` distinct payees — a smaller set than advertised.
    function test_revertsOnDuplicateRecipients() public {
        address[] memory duplicated = new address[](3);
        duplicated[0] = recipients[0];
        duplicated[1] = recipients[1];
        duplicated[2] = recipients[1];

        _expectRejected(
            duplicated,
            abi.encodeWithSelector(IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__RecipientsNotSorted.selector)
        );
    }

    /// @dev Zero can only sort first, which is why one leading check covers the whole list.
    function test_revertsOnZeroRecipient() public {
        address[] memory withZero = new address[](3);
        withZero[0] = address(0);
        withZero[1] = recipients[0];
        withZero[2] = recipients[1];

        _expectRejected(
            withZero,
            abi.encodeWithSelector(IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__InvalidRecipient.selector)
        );
    }

    /// @dev The index must come with a proof: a handle alice already owns is not accepted without one.
    function test_revertsOnEmptyIndexProof() public {
        (externalEuint64 amount, bytes memory amountProof) = encryptUint64(SEND, address(token), alice);
        (externalEuint8 index,) = encryptUint8(0, address(decoy), alice);

        vm.prank(alice);
        vm.expectRevert(IConfidentialDecoyTransfer.ConfidentialDecoyTransfer__EmptyInputProof.selector);
        token.confidentialTransferAndCall(
            address(decoy), amount, amountProof, abi.encode(recipients, index, new bytes(0))
        );
    }

    /**
     * @dev A fresh index is verified against the holder and the decoy instance. A proof produced
     * for the token (the contract the client is actually talking to) is the natural mistake, and
     * it must not go through.
     */
    function test_revertsOnIndexProofBoundToTheToken() public {
        _sendWithMisboundProof(alice, address(token));
    }

    /// @dev A proof produced for someone else cannot be replayed by the sender.
    function test_revertsOnIndexProofBoundToAnotherUser() public {
        _sendWithMisboundProof(makeAddr("someone-else"), address(decoy));
    }

    /**
     * @dev The index must be an encrypted `uint8`. An input of any other encrypted type must be
     * rejected, even with a valid proof bound to the holder and the decoy instance: nothing else
     * checks the type of a handle, and it would be compared with the positions as if it were an
     * index.
     */
    function test_revertsOnIndexOfAnotherType() public {
        (externalEbool eBool, bytes memory boolProof) = encryptBool(true, address(decoy), alice);
        _expectIndexRejected(externalEbool.unwrap(eBool), boolProof, INVALID_TYPE);

        (externalEuint16 eUint16, bytes memory uint16Proof) = encryptUint16(1, address(decoy), alice);
        _expectIndexRejected(externalEuint16.unwrap(eUint16), uint16Proof, INVALID_TYPE);

        (externalEuint32 eUint32, bytes memory uint32Proof) = encryptUint32(1, address(decoy), alice);
        _expectIndexRejected(externalEuint32.unwrap(eUint32), uint32Proof, INVALID_TYPE);

        (externalEuint64 eUint64, bytes memory uint64Proof) = encryptUint64(1, address(decoy), alice);
        _expectIndexRejected(externalEuint64.unwrap(eUint64), uint64Proof, INVALID_TYPE);

        (externalEuint128 eUint128, bytes memory uint128Proof) = encryptUint128(1, address(decoy), alice);
        _expectIndexRejected(externalEuint128.unwrap(eUint128), uint128Proof, INVALID_TYPE);

        (externalEuint256 eUint256, bytes memory uint256Proof) = encryptUint256(1, address(decoy), alice);
        _expectIndexRejected(externalEuint256.unwrap(eUint256), uint256Proof, INVALID_TYPE);

        (externalEaddress eAddress, bytes memory addressProof) = encryptAddress(recipients[1], address(decoy), alice);
        _expectIndexRejected(externalEaddress.unwrap(eAddress), addressProof, INVALID_TYPE);

        for (uint256 i = 0; i < recipients.length; ++i) {
            assertEq(_balance(recipients[i]), 0, "nothing must be delivered");
        }
        assertEq(_balance(alice), MINT, "sender keeps the whole balance");
    }
}
