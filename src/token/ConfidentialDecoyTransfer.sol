// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity ^0.8.28;

import {FHE, ebool, euint8, euint64, externalEuint8} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {FheType} from "@fhevm/solidity/lib/FheType.sol";
import {Impl, IFHEVMExecutor} from "@fhevm/solidity/lib/Impl.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

import {IERC7984} from "@openzeppelin/confidential-contracts/interfaces/IERC7984.sol";

import {IConfidentialDecoyTransfer} from "./interfaces/IConfidentialDecoyTransfer.sol";

/**
 * @title ConfidentialDecoyTransfer
 *
 * @dev A confidential ERC-7984 transfer to one recipient, hidden among `N - 1` decoys.
 *
 * Confidential transfers hide the amount, but not the recipient. To hide the recipient,
 * this contract sends the transfer to several addresses at once: only one of them, chosen
 * by an encrypted index, gets the real amount — the others get an encrypted zero. From the
 * outside, all transfers look the same.
 *
 * This only works if both sides behave carefully. Decoys must be indistinguishable from
 * real recipients across the sender's history: a fixed decoy set is exposed by intersecting
 * recipient lists, and always-fresh decoys expose any recipient that recurs. The receiver
 * should not spend the funds right away: decoys never spend anything, so the first address
 * that moves funds is likely the real recipient.
 *
 * @dev The token is fixed at deployment to prevent a malicious token contract from leaking
 * a user's index handle: if any caller could pose as the token, an attacker could invoke the
 * hook with a victim's handle and decrypt the index-derived legs through recipients it
 * controls. Binding to one token limits this power to the contract the sender already
 * trusts with their balance.
 *
 * @dev We expect the confidential transfer to be all-or-zero encrypted values (the standard
 * ERC-7984 behavior). A token that transfers partial amounts could break the transfer logic.
 */
contract ConfidentialDecoyTransfer is IConfidentialDecoyTransfer, ZamaEthereumConfig, ReentrancyGuardTransient {
    /// @dev Fewer than two recipients means no decoy, and therefore no privacy.
    uint256 public constant MIN_RECIPIENTS = 2;

    /// @dev Bounded by the per-transaction HCU limit, well below the 255 that `euint8` allows.
    uint256 public constant MAX_RECIPIENTS = 16;

    /// @dev The one token this instance serves. See {ConfidentialDecoyTransferFactory}.
    IERC7984 public immutable token;

    /// @dev Encrypted zero sent to the decoys, created once at deployment.
    euint64 private immutable _eZero;

    constructor(IERC7984 token_) {
        require(address(token_) != address(0), ConfidentialDecoyTransfer__InvalidToken());
        token = token_;

        euint64 eZero = FHE.asEuint64(0);
        FHE.allowThis(eZero);
        _eZero = eZero;
    }

    /**
     * @inheritdoc IConfidentialDecoyTransfer
     *
     * @dev Receiver hook that performs the decoy transfer. It decodes the recipient list from
     * `data`, sends one transfer per recipient (the real amount at the encrypted `realIndex`,
     * an encrypted zero everywhere else), and returns the remainder to `from`.
     *
     * Always returns an encrypted `true`. An encrypted `false` would ask the token to claw
     * back funds this hook has already distributed, which ERC-7984 only supports best-effort.
     * Instead, invalid input reverts before any transfer, and an index that matches no
     * recipient results in the whole amount being returned to `from`.
     */
    function onConfidentialTransferReceived(address, address from, euint64 eAmount, bytes calldata data)
        external
        nonReentrant
        returns (ebool)
    {
        // Only the ERC-7984 token should call this contract
        require(msg.sender == address(token), ConfidentialDecoyTransfer__UnauthorizedCaller(msg.sender));

        // Extract the input data
        (address[] memory recipients, externalEuint8 eExtIndexInput, bytes memory inputProof) =
            abi.decode(data, (address[], externalEuint8, bytes));

        _checkRecipients(recipients);

        // Extract the real index from the input data
        euint8 realIndex = _verifyIndex(from, eExtIndexInput, inputProof);

        // Send the real amount to the selected recipient and an encrypted zero to the others
        euint64 eDistributed = _distribute(recipients, realIndex, eAmount);

        // Compute the remainder of the amount that was not distributed to any recipient.
        // Could be because of an invalid index or a zero transfer fallback to a recipient.
        euint64 eRemainder = FHE.sub(eAmount, eDistributed);
        FHE.allowTransient(eRemainder, address(token));
        token.confidentialTransfer(from, eRemainder);

        // Let `from` audit the outcome of the transfer .
        FHE.allow(realIndex, from);
        FHE.allow(eDistributed, from);
        emit ConfidentialDecoyTransferExecuted(from, recipients, realIndex, eDistributed);

        return FHE.allowTransient(FHE.asEbool(true), msg.sender);
    }

    /// @dev Reverts unless `recipients` holds an accepted number of distinct, non-zero addresses
    /// in strictly ascending order.
    function _checkRecipients(address[] memory recipients) private pure {
        uint256 numberOfRecipients = recipients.length;
        require(
            numberOfRecipients >= MIN_RECIPIENTS && numberOfRecipients <= MAX_RECIPIENTS,
            ConfidentialDecoyTransfer__InvalidRecipientCount(numberOfRecipients)
        );

        // Zero can only sort first, so one leading check covers the whole list. The sort below
        // would reject it too, but with a misleading error.
        require(recipients[0] != address(0), ConfidentialDecoyTransfer__InvalidRecipient());

        // Ensure the recipients are sorted to avoid duplicates
        address prevRecipient = address(0);
        for (uint256 i = 0; i < numberOfRecipients; ++i) {
            require(recipients[i] > prevRecipient, ConfidentialDecoyTransfer__RecipientsNotSorted());
            prevRecipient = recipients[i];
        }
    }

    /// @dev Sends one confidential transfer per recipient: `eAmount` to the one at `realIndex`, an
    /// encrypted zero to the others. Returns the total the token actually delivered.
    function _distribute(address[] memory recipients, euint8 realIndex, euint64 eAmount)
        private
        returns (euint64 eDistributed)
    {
        uint256 numberOfRecipients = recipients.length;
        euint64[] memory eTransferred = new euint64[](numberOfRecipients);

        // Do a confidential transfer for each recipients.
        for (uint8 i = 0; i < numberOfRecipients; ++i) {
            // Get the encrypted amount based on the real index
            euint64 eAmountToSend = FHE.select(FHE.eq(realIndex, i), eAmount, _eZero);

            // Do a confidential transfer with the real amount or zero
            FHE.allowTransient(eAmountToSend, address(token));
            eTransferred[i] = token.confidentialTransfer(recipients[i], eAmountToSend);
        }

        // Total actually delivered. 
        eDistributed = FHE.sum(eTransferred);
    }

    /**
     * @dev Verifies the encrypted index against its input proof. The index must be a fresh
     * encrypted input: an existing handle passed without a proof is rejected.
     *
     * The proof must be bound to `from`, the holder whose funds are moved, and not to the
     * operator that submits the transfer. The hook lets `from` decrypt the index, so `from` must
     * be the party it was encrypted for. Binding it to the operator instead would let every user
     * of a shared operator reuse another user's index with themselves as `from`, and decrypt it.
     *
     * An operator that `from` approved on the token is trusted with the index too: it can reuse
     * an index of `from` and learn its value through recipients it controls.
     *
     * NOTE: in an operator transfer, the client encrypts the amount for the operator, as the token
     * requires, but the index for the holder.
     */
    function _verifyIndex(address from, externalEuint8 eExtIndexInput, bytes memory inputProof)
        private
        returns (euint8)
    {
        require(inputProof.length != 0, ConfidentialDecoyTransfer__EmptyInputProof());

        return euint8.wrap(
            IFHEVMExecutor(Impl.getCoprocessorConfig().CoprocessorAddress)
                .verifyInput(externalEuint8.unwrap(eExtIndexInput), from, inputProof, FheType.Uint8)
        );
    }
}
