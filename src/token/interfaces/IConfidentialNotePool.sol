// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {eaddress, ebool, euint64} from "@fhevm/solidity/lib/FHE.sol";

import {IERC7984Receiver} from "@openzeppelin/confidential-contracts/interfaces/IERC7984Receiver.sol";

interface IConfidentialNotePool is IERC7984Receiver {
    /// @dev A deposit waiting to be claimed: who made it, the encrypted address that can claim
    /// it, and the encrypted amount still in the pool for it (zero once claimed or cancelled).
    struct Note {
        address sender;
        eaddress eRecipient;
        euint64 eRemaining;
    }

    /// @dev Emitted when `sender` deposited a note. Both handles are decryptable by `sender`:
    /// `eRecipient` is the address that can claim the note, and `eAmount` is what the token
    /// actually moved into the pool.
    event NoteCreated(uint256 indexed noteId, address indexed sender, eaddress eRecipient, euint64 eAmount);

    /// @dev Emitted when a claim was made for `recipient` over `noteIds`. `eClaimed` is what the
    /// token delivered: the total of the notes addressed to `recipient`, zero when none was.
    event NotesClaimed(address indexed recipient, uint256[] noteIds, euint64 eClaimed);

    /// @dev Emitted when the sender of `noteId` took back what remained of it.
    event NoteCancelled(uint256 indexed noteId);

    /// @dev The hook was invoked by `caller`, which is not the token this instance is bound to.
    error ConfidentialNotePool__UnauthorizedCaller(address caller);

    /// @dev The instance cannot be bound to the zero address.
    error ConfidentialNotePool__InvalidToken();

    /// @dev The recipient came without an input proof. Only a fresh encrypted input is accepted.
    error ConfidentialNotePool__EmptyInputProof();

    /// @dev `count` is outside [{MIN_NOTES}, {MAX_NOTES}].
    error ConfidentialNotePool__InvalidNoteCount(uint256 count);

    /// @dev The note ids are not in strictly ascending order, or contain a duplicate.
    error ConfidentialNotePool__NotesNotSorted();

    /// @dev No note exists with id `noteId`.
    error ConfidentialNotePool__UnknownNote(uint256 noteId);

    /// @dev `caller` is not the sender of `noteId`.
    error ConfidentialNotePool__NotNoteSender(uint256 noteId, address caller);

    /// @notice Returns the number of notes ever created. Note ids go from 0 to this number minus one.
    function totalNotes() external view returns (uint256);

    /// @notice Returns the note with id `noteId`.
    function getNote(uint256 noteId) external view returns (Note memory);

    /**
     * @notice Claims over a set of notes for `recipient`, which receives the total of the notes
     * addressed to it, and an encrypted zero for the others. Anyone can call it for any account.
     *
     * @param recipient The account to claim for. It is the one that gets paid, not the caller.
     * @param noteIds The notes to claim over, in strictly ascending order.
     * @return eClaimed The total claimed, which `recipient` can decrypt through the token.
     */
    function claim(address recipient, uint256[] calldata noteIds) external returns (euint64 eClaimed);

    /**
     * @notice Returns what remains of a note to its sender.
     *
     * @param noteId The note to cancel. The caller must be its sender.
     */
    function cancel(uint256 noteId) external;

    /**
     * @notice Creates a note from a confidential transfer to the pool.
     *
     * @param operator The address which initiated the transfer.
     * @param from The address which previously owned the token. It becomes the sender of the note.
     * @param eAmount The encrypted amount being transferred, which becomes the amount of the note.
     * @param data Encoded encrypted recipient and its input proof. The recipient must be encrypted
     * for `from`, not for `operator`.
     */
    function onConfidentialTransferReceived(address operator, address from, euint64 eAmount, bytes calldata data)
        external
        returns (ebool);
}
