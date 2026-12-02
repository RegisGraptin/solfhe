// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {ebool, euint8, euint64} from "@fhevm/solidity/lib/FHE.sol";

import {IERC7984} from "@openzeppelin/confidential-contracts/interfaces/IERC7984.sol";
import {IERC7984Receiver} from "@openzeppelin/confidential-contracts/interfaces/IERC7984Receiver.sol";

interface IConfidentialDecoyTransfer is IERC7984Receiver {
    /// @dev Emitted when an amount was fanned out over `recipients` on behalf of `from`.
    /// Both handles are decryptable by `from`: `eRealIndex` is the index that selected the
    /// recipient, and `eDistributed` is what was actually delivered — equal to the amount on
    /// success, zero when the transfer bounced back to `from` in full.
    event ConfidentialDecoyTransferExecuted(
        address indexed from, address[] recipients, euint8 eRealIndex, euint64 eDistributed
    );

    /// @dev The hook was invoked by `caller`, which is not the token this instance is bound to.
    error ConfidentialDecoyTransfer__UnauthorizedCaller(address caller);

    /// @dev The instance cannot be bound to the zero address.
    error ConfidentialDecoyTransfer__InvalidToken();

    /// @dev The index came without an input proof. Only a fresh encrypted input is accepted.
    error ConfidentialDecoyTransfer__EmptyInputProof();

    /// @dev `count` is outside [{MIN_RECIPIENTS}, {MAX_RECIPIENTS}].
    error ConfidentialDecoyTransfer__InvalidRecipientCount(uint256 count);

    /// @dev A recipient was the zero address, which ERC-7984 transfers reject.
    error ConfidentialDecoyTransfer__InvalidRecipient();

    /// @dev The recipients are not in strictly ascending address order, or contain a duplicate.
    error ConfidentialDecoyTransfer__RecipientsNotSorted();

    /**
     * @notice Confidentially transfers tokens to one recipient hidden among decoys.
     *
     * @param operator The address which initiated the transfer.
     * @param from The address which previously owned the token.
     * @param eAmount The encrypted amount being transferred.
     * @param data Encoded recipient list, real index, and input proof. The recipient list needs
     * to be sorted in strictly ascending order preventing duplicates. The index must be encrypted
     * for `from`, not for `operator`.
     */
    function onConfidentialTransferReceived(address operator, address from, euint64 eAmount, bytes calldata data)
        external
        returns (ebool);
}
