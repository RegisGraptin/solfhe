# solfhe

Small, self-contained FHE components for [Zama's FHEVM](https://github.com/zama-ai/fhevm), built with Foundry.

> [!WARNING]
> Unaudited, independently provided code. Not for production use.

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
