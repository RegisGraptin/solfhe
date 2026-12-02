# solfhe

Confidential transfers that also hide the recipient, for [ERC-7984](https://eips.ethereum.org/EIPS/eip-7984) tokens on
[Zama's FHEVM](https://github.com/zama-ai/fhevm), built with Foundry.

> [!WARNING]
> Unaudited, independently provided code. Not for production use.

## Contracts

- [`ConfidentialDecoyTransfer`](src/token/ConfidentialDecoyTransfer.sol): sends a confidential transfer to one
  recipient hidden among `N - 1` decoys. An encrypted index picks the address that gets the real amount; the others
  get an encrypted zero.
- [`ConfidentialDecoyTransferFactory`](src/token/ConfidentialDecoyTransferFactory.sol): deploys one
  `ConfidentialDecoyTransfer` per token.
- [`ConfidentialNotePool`](src/token/ConfidentialNotePool.sol): the pull version. A sender deposits a note for an
  encrypted recipient; anyone can claim over a set of notes for an account, which is paid only the ones addressed
  to it.
- [`FheHandle`](src/libraries/FheHandle.sol): reads the type embedded in a ciphertext handle, to check handles that
  do not come with an input proof.

## Setup

Requires [Foundry](https://getfoundry.sh). Dependencies are managed with
[soldeer](https://soldeer.xyz) into `dependencies/`, not git submodules in `lib/`.

```bash
forge soldeer install
forge build
forge test
```

## License

BSD-3-Clause-Clear. See [LICENSE](LICENSE).
