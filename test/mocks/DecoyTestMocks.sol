// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE, ebool, euint64, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {ERC7984} from "@openzeppelin/confidential-contracts/token/ERC7984/ERC7984.sol";

import {IConfidentialDecoyTransfer} from "../../src/token/interfaces/IConfidentialDecoyTransfer.sol";

/// @dev Minimal mintable ERC-7984 for tests.
contract ERC7984TestToken is ERC7984, ZamaEthereumConfig {
    constructor(string memory name, string memory symbol, string memory uri) ERC7984(name, symbol, uri) {}

    function mint(address to, externalEuint64 amount, bytes memory inputProof) public {
        _mint(to, FHE.fromExternal(amount, inputProof));
    }
}

/**
 * @dev A token whose `confidentialTransfer` re-enters the receiver hook. {ConfidentialDecoyTransfer}
 * calls the token once per recipient while the hook is still running, so this is the surface the
 * reentrancy guard has to cover.
 */
contract ReentrantToken is ZamaEthereumConfig {
    IConfidentialDecoyTransfer private _decoy;
    address private _from;
    euint64 private _eAmount;
    bytes private _data;

    /// @dev Plays the token's side of `confidentialTransferAndCall`: invokes the hook with `msg.sender` as operator.
    function attack(IConfidentialDecoyTransfer decoy, address from, bytes calldata data) external returns (ebool) {
        _decoy = decoy;
        _from = from;
        _data = data;
        _eAmount = FHE.asEuint64(100);
        FHE.allowThis(_eAmount);
        FHE.allowTransient(_eAmount, address(decoy));
        return decoy.onConfidentialTransferReceived(msg.sender, from, _eAmount, data);
    }

    /// @dev Called by the hook for each recipient. Re-enters the hook instead of moving tokens.
    function confidentialTransfer(address, euint64) external returns (euint64) {
        FHE.allowTransient(_eAmount, address(_decoy));
        _decoy.onConfidentialTransferReceived(_from, _from, _eAmount, _data);
        return _eAmount;
    }
}
