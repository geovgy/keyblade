## Foundry

**Foundry is a blazing fast, portable and modular toolkit for Ethereum application development written in Rust.**

Foundry consists of:

- **Forge**: Ethereum testing framework (like Truffle, Hardhat and DappTools).
- **Cast**: Swiss army knife for interacting with EVM smart contracts, sending transactions and getting chain data.
- **Anvil**: Local Ethereum node, akin to Ganache, Hardhat Network.
- **Chisel**: Fast, utilitarian, and verbose solidity REPL.

## Documentation

https://book.getfoundry.sh/

## Usage

### Build

```shell
$ forge build
```

### Test

```shell
$ forge test
```

### Format

```shell
$ forge fmt
```

### Gas Snapshots

```shell
$ forge snapshot
```

### Anvil

```shell
$ anvil
```

### Deploy

```shell
$ forge script script/Counter.s.sol:CounterScript --rpc-url <your_rpc_url> --private-key <your_private_key>
```

### EEZ deployment

Configure the deployment variables in [.env.eez.example](.env.eez.example), then
run these commands from `contracts/` with your Forge signer (`--account deployer`
below):

```shell
FOUNDRY_PROFILE=eez forge script script/deploy/DeployEEZ.s.sol:DeployEEZ --sig 'runRollupX()' --rpc-url "$ROLLUPX_RPC_URL" --account deployer --broadcast
FOUNDRY_PROFILE=eez forge script script/deploy/DeployEEZ.s.sol:DeployEEZ --sig 'runMainnet()' --rpc-url "$MAINNET_RPC_URL" --account deployer --broadcast
```

1. Use a RollupX RPC or its L2 composer ingress for `ROLLUPX_RPC_URL`. This phase
   deploys the registry, authorization contract, Poseidon2 and Honk verifiers.
2. Copy the printed registry and authorization addresses into the deployment
   variables. Use Ethereum mainnet's L1 composer ingress for `MAINNET_RPC_URL`.
   This phase deploys the EEZ proxies, account implementation, factory and
   simulation helper.

Each phase deploys on its RPC's source chain; the composer forwards these local
transactions. Both chains require the Safe singleton factory to exist already.
Omit `--broadcast` for a simulation. Live composer broadcasting is unverified.

### Cast

```shell
$ cast <subcommand>
```

### Help

```shell
$ forge --help
$ anvil --help
$ cast --help
```
