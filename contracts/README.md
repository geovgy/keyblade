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
below). Omit `--broadcast` for a simulation:

```shell
FOUNDRY_PROFILE=eez forge script script/deploy/DeployEEZ.s.sol:DeployEEZ --sig 'runRollupX()' --rpc-url "$ROLLUPX_RPC_URL" --account deployer --broadcast
FOUNDRY_PROFILE=eez forge script script/deploy/DeployEEZ.s.sol:DeployEEZ --sig 'runMainnet()' --rpc-url "$MAINNET_RPC_URL" --account deployer --broadcast
```

1. Use a RollupX RPC or its L2 composer ingress for `ROLLUPX_RPC_URL`. This phase
   deploys the registry, authorization contract, Poseidon2 and Honk verifiers,
   plus their linked libraries. It uses the standard CREATE2 deployer at
   `0x4e59b44847b379578588920cA78FbF26c0B4956C`, already present on RollupX.
   The script verifies its runtime bytecode. No Safe singleton factory is needed
   on RollupX. The deployment salt and initcode determine addresses, and reruns
   reuse contracts that already exist.
2. Copy the printed registry and authorization addresses into the deployment
   variables. Use Ethereum mainnet's L1 composer ingress for `MAINNET_RPC_URL`.
   This phase deploys the EEZ proxies, account implementation, factory and
   simulation helper.

Each phase deploys on its RPC's source chain; the composer forwards these local
transactions. This direct route needs gas funds on both chains. The mainnet phase
continues using the Safe singleton factory at
`0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7`. RollupX addresses differ from the
former Safe-based route, so use the newly printed addresses. Existing contracts
and accounts are not migrated by changing this script.

#### RollupX deployment paid from Ethereum through the composer

The optional [composer deployment runner](script/deploy/DeployRollupXViaComposer.ts)
calls RollupX's standard CREATE2 deployer through its Ethereum EEZ proxy. Set
`EEZ_COMPOSER_RPC_URL` to the **L1-to-RollupX composer ingress**, plus the same
RPCs, chain IDs, protocol rollup ID, mainnet EEZ manager and `SALT` as above.
`MAINNET_RPC_URL` supplies mainnet reads and receipts. `EEZ_MAINNET_MANAGER` is
the L1 EEZ registry/execution manager, not the per-rollup proof manager.
`ROLLUPX_PROTOCOL_ID` is the protocol registration ID, not the RollupX EVM chain ID.

From the repository root, start with a public sender address and no signing key:

```shell
bun run --cwd contracts deploy:rollupx:composer --sender <public-deployer-address>
```

The default mode runs `DeployEEZ.runRollupX()` **without broadcasting** to obtain
Forge's exact linked CREATE2 calldata. It validates every target, salt, initcode,
source chain and library address, and prints the resulting RollupX addresses.
It does not read a signing key, sign transactions or submit them. `FORGE_BIN`
can select a Forge binary if it is not on `PATH`.

If the factory's mainnet EEZ proxy is missing, this dry run estimates its creation
and stops after printing the plan. It cannot quote remote calls to an absent
proxy. If the proxy exists, it quotes the first pending remote deployment;
later quotes may require libraries/contracts from preceding steps. Neither case
claims a complete cross-chain simulation or an all-in fee estimate.

For an authorized live deployment, export a dedicated `DEPLOYER_PRIVATE_KEY`
through a secure local environment, then add `--broadcast` to that command.
The runner creates the factory proxy on mainnet if necessary, obtains and
validates a fresh `eez_quoteFee` quote for each remote deployment, signs the exact
quoted gas/fee/nonce fields, and sends only through the L1 composer. It verifies
mainnet receipts and the resulting RollupX bytecode before proceeding. All
deployment transactions are signed on Ethereum mainnet, so the deployment wallet
needs mainnet ETH; it does not need a RollupX balance for this route. The app's
registry relayer will still need RollupX gas funds for later registrations/updates.

`MAX_COMPOSER_TX_FEE_WEI` caps each transaction's maximum fee (default: 0.01 ETH).
It is a per-transaction cap, not a total deployment budget. Proxy creation also
obeys this cap. Unsupported fee APIs, stale/mismatched quotes or unavailable
composition stop the runner; it never falls back to an unquoted transaction or a
public-RPC broadcast. Fee quoting and validation use EEZ's upstream
`sdk/l2-fees.mjs` directly through the `eez-rollupx-sdk` Bun Git dependency,
pinned to commit `81404f15e57c699c398538b54447817774c70c1f`. The SDK is provided
in EEZ's repository without a standalone package manifest; no local copy is kept.

Use one process and a dedicated signer nonce stream. The ignored journal under
`contracts/broadcast/DeployEEZ.s.sol/1/rollupx-composer-*.json` saves signed bytes
and the expected transaction hash **before submission**. Keep it after a timeout;
rerunning reconciles the saved receipt before preparing more transactions. If
submission was not acknowledged, resolve that exact transaction and nonce before
retrying. Do not delete a pending record to force a new transaction. A crashed
process can leave a `.lock` file; remove it only after confirming the process has
stopped. `EEZ_DEPLOYMENT_STATE` selects a separate journal for a different salt
or network configuration.

After this RollupX phase, feed its registry/authorization addresses into
`DeployEEZ.runMainnet()` as usual. Both RollupX deployment routes produce the same
addresses for the same salt, linked initcode and preexisting library state.

Cross-chain CREATE2 is covered by the composer's upstream
[native-settlement tests](https://github.com/eez-association/eez-rollupX/blob/81404f15e57c699c398538b54447817774c70c1f/crates/eez-node-e2e/tests/cross_chain/nested_creation.rs).
This repository's tests cover plan conversion, fee validation and local
deployments. Live deployment of this application's full dependency set through
the composer remains unverified; a dry-run plan does not establish live acceptance.

Deployment checks, from the repository root:

```shell
FOUNDRY_PROFILE=eez forge test --root contracts --match-path 'test/script/*.t.sol' --threads 1
bun run --cwd contracts test:deploy
bun run --cwd contracts typecheck:deploy
```

The deployment tests run serially because Forge's environment-variable cheatcodes
share process environment state across suites.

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
