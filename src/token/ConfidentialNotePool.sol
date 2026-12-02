// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {FHE, ebool, eaddress, euint64, externalEaddress} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {FheType} from "@fhevm/solidity/lib/FheType.sol";
import {Impl, IFHEVMExecutor} from "@fhevm/solidity/lib/Impl.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

import {IERC7984} from "@openzeppelin/confidential-contracts/interfaces/IERC7984.sol";

import {IConfidentialNotePool} from "./interfaces/IConfidentialNotePool.sol";

/**
 * @title ConfidentialNotePool
 *
 * @dev A pull-based confidential ERC-7984 transfer: the sender deposits a note for an encrypted
 * recipient, and the recipient claims it later among decoy notes.
 *
 * A deposit only shows that the sender put something in the pool. To collect, a claim is made
 * for an account over a set of notes: the account is paid the notes addressed to it, and an
 * encrypted zero for the others. From the outside, every claim looks the same — one transfer of
 * an encrypted amount to that account — whether it collected one note, several, or none.
 *
 * Claiming is permissionless: anyone can claim for any account over any notes, so a keeper can
 * do it on behalf of the recipients. The funds only ever go to the recipient of a note: the
 * caller gets nothing and cannot decrypt what was paid. A recipient does not need to know which
 * notes are its own: a sweep over the recent ones delivers whatever was addressed to it.
 *
 * This only works if claims are made carefully. A claim hides which note paid, not which account
 * it was made for: if claims are only ever made for real recipients, a claim shows that its
 * account was paid by one of the senders in the set. The decoy notes must also be plausible: a
 * note that its sender cancelled is publicly empty and hides nothing.
 *
 * @dev The token is fixed at deployment, so that only the contract the senders already trust
 * with their balance can create notes.
 *
 * WARNING: a note is cleared when it is claimed or cancelled, before the token transfer, and
 * the pool does not check what the token then delivers. If the token delivers less than what
 * the pool asks for, the difference stays in the pool and nobody can recover it. A standard
 * ERC-7984 token always delivers in full, because the pool's balance covers its notes. A token
 * that can restrict the pool's own account (a frozen balance, for instance) does not give that
 * guarantee, and must not be used with this contract.
 */
contract ConfidentialNotePool is IConfidentialNotePool, ZamaEthereumConfig, ReentrancyGuardTransient {
    /// @dev Fewer than two notes means no decoy, and therefore no privacy.
    uint256 public constant MIN_NOTES = 2;

    /// @dev Bounded by the number of operands `FHE.sum` accepts for `euint64`.
    uint256 public constant MAX_NOTES = 60;

    /// @dev The one token this instance serves.
    IERC7984 public immutable token;

    /// @dev Encrypted zero paid for the decoy notes, created once at deployment.
    euint64 private immutable _eZero;

    Note[] private _notes;

    constructor(IERC7984 token_) {
        require(address(token_) != address(0), ConfidentialNotePool__InvalidToken());
        token = token_;
        _eZero = FHE.allowThis(FHE.asEuint64(0));
    }

    /// @inheritdoc IConfidentialNotePool
    function totalNotes() external view returns (uint256) {
        return _notes.length;
    }

    /// @inheritdoc IConfidentialNotePool
    function getNote(uint256 noteId) external view returns (Note memory) {
        require(noteId < _notes.length, ConfidentialNotePool__UnknownNote(noteId));
        return _notes[noteId];
    }

    /**
     * @inheritdoc IConfidentialNotePool
     *
     * @dev Receiver hook that creates a note. It decodes the encrypted recipient from `data` and
     * stores it with the amount the token moved into the pool.
     *
     * Always returns an encrypted `true`: the pool keeps the amount until the note is claimed or
     * cancelled. A transfer that moved nothing, because of an insufficient balance or a zero
     * amount, creates an empty note.
     */
    function onConfidentialTransferReceived(address, address from, euint64 eAmount, bytes calldata data)
        external
        nonReentrant
        returns (ebool)
    {
        // Only the ERC-7984 token should call this contract
        require(msg.sender == address(token), ConfidentialNotePool__UnauthorizedCaller(msg.sender));

        // Extract the input data
        (externalEaddress eExtRecipientInput, bytes memory inputProof) = abi.decode(data, (externalEaddress, bytes));

        eaddress eRecipient = _verifyRecipient(from, eExtRecipientInput, inputProof);

        // Keep both handles across transactions, and let `from` read back the note it created
        FHE.allowThis(eRecipient);
        FHE.allow(eRecipient, from);
        FHE.allowThis(eAmount);

        uint256 noteId = _notes.length;
        _notes.push(Note({sender: from, eRecipient: eRecipient, eRemaining: eAmount}));

        emit NoteCreated(noteId, from, eRecipient, eAmount);

        return FHE.allowTransient(FHE.asEbool(true), msg.sender);
    }

    /**
     * @inheritdoc IConfidentialNotePool
     *
     * @dev Each note is compared with `recipient`. A note addressed to it is paid in full and
     * cleared; the others are left as they are. Every note of the set is rewritten either way, so
     * the storage footprint does not show which ones paid.
     */
    function claim(address recipient, uint256[] calldata noteIds) external nonReentrant returns (euint64 eClaimed) {
        _checkNoteIds(noteIds);

        uint256 numberOfNotes = noteIds.length;
        euint64[] memory ePayouts = new euint64[](numberOfNotes);

        for (uint256 i = 0; i < numberOfNotes; ++i) {
            Note storage note = _notes[noteIds[i]];
            euint64 eRemaining = note.eRemaining;

            // Pay the note in full if it is addressed to `recipient`, zero otherwise
            ePayouts[i] = FHE.select(FHE.eq(note.eRecipient, recipient), eRemaining, _eZero);

            // A paid note is cleared, so that it cannot be claimed twice. The payout is either the
            // whole remaining amount or zero, so XOR-ing it out leaves zero or the amount untouched,
            // for less HCU than a second select.
            note.eRemaining = FHE.allowThis(FHE.xor(eRemaining, ePayouts[i]));
        }

        // A single transfer for the whole set, whatever the number of notes that paid. The token
        // lets `recipient`, and not the caller, decrypt the amount it reports as transferred.
        euint64 eTotal = FHE.sum(ePayouts);
        FHE.allowTransient(eTotal, address(token));
        eClaimed = token.confidentialTransfer(recipient, eTotal);

        emit NotesClaimed(recipient, noteIds, eClaimed);
    }

    /**
     * @inheritdoc IConfidentialNotePool
     *
     * @dev Always transfers the remaining amount, an encrypted zero if the note was already
     * claimed, so that cancelling does not show whether the note was claimed.
     */
    function cancel(uint256 noteId) external nonReentrant {
        require(noteId < _notes.length, ConfidentialNotePool__UnknownNote(noteId));

        Note storage note = _notes[noteId];
        require(msg.sender == note.sender, ConfidentialNotePool__NotNoteSender(noteId, msg.sender));

        euint64 eRemaining = note.eRemaining;
        note.eRemaining = _eZero;

        FHE.allowTransient(eRemaining, address(token));
        token.confidentialTransfer(msg.sender, eRemaining);

        emit NoteCancelled(noteId);
    }

    /// @dev Reverts unless `noteIds` holds an accepted number of existing notes in strictly
    /// ascending order.
    function _checkNoteIds(uint256[] calldata noteIds) private view {
        uint256 numberOfNotes = noteIds.length;
        require(
            numberOfNotes >= MIN_NOTES && numberOfNotes <= MAX_NOTES,
            ConfidentialNotePool__InvalidNoteCount(numberOfNotes)
        );

        // Ensure the notes are sorted to avoid duplicates
        for (uint256 i = 1; i < numberOfNotes; ++i) {
            require(noteIds[i] > noteIds[i - 1], ConfidentialNotePool__NotesNotSorted());
        }

        // The ids are sorted, so the last one is the highest
        uint256 lastNoteId = noteIds[numberOfNotes - 1];
        require(lastNoteId < _notes.length, ConfidentialNotePool__UnknownNote(lastNoteId));
    }

    /**
     * @dev Verifies the encrypted recipient against its input proof. The recipient must be a fresh
     * encrypted input: an existing handle passed without a proof is rejected.
     *
     * The proof must be bound to `from`, the holder whose funds are moved, and not to the
     * operator that submits the transfer. The hook lets `from` decrypt the recipient, so `from`
     * must be the party it was encrypted for.
     *
     * NOTE: in an operator transfer, the client encrypts the amount for the operator, as the token
     * requires, but the recipient for the holder.
     */
    function _verifyRecipient(address from, externalEaddress eExtRecipientInput, bytes memory inputProof)
        private
        returns (eaddress)
    {
        require(inputProof.length != 0, ConfidentialNotePool__EmptyInputProof());

        return eaddress.wrap(
            IFHEVMExecutor(Impl.getCoprocessorConfig().CoprocessorAddress)
                .verifyInput(externalEaddress.unwrap(eExtRecipientInput), from, inputProof, FheType.Uint160)
        );
    }
}
