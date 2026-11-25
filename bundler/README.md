# EEZ ERC-4337 bundler

A controlled EntryPoint v0.8 bundler for Ethereum mainnet accounts whose authorization runs on RollupX. It signs one `handleOps` transaction per UserOperation with `PRIVATE_KEY` and sends it exclusively through EEZ's L1 composer ingress. The composer handles remote execution, attestation, posting and same-block inclusion.

## Run

Install from the repository root:

```sh
bun install --filter eez-bundler
```

First deploy with [DeployEEZ](../contracts/script/deploy/DeployEEZ.s.sol), following the deployment phases in the [integration plan](../docs/eez-integration-plan.md). It deploys the mainnet rollback-only simulation helper as well as the account implementation, factory and EEZ proxies.

```sh
cd bundler
cp .env.example .env
# Fill in PRIVATE_KEY, L1_RPC_URL, EEZ_COMPOSER_RPC_URL and SIMULATION_ADDRESS.
bun run start
```

`L1_RPC_URL` serves source-chain reads and receipts. `EEZ_COMPOSER_RPC_URL` must be the **L1-to-RollupX ingress**, with composed `eth_estimateGas` and `eth_sendRawTransaction` support. Both must return `CHAIN_ID` (default `1`). `SIMULATION_ADDRESS` must contain the helper deployed for `ENTRY_POINT`; startup checks these relationships. Obtain endpoints from your confirmed EEZ deployment; an ordinary Ethereum RPC is insufficient.

The service listens on `127.0.0.1:4337` by default. Setting `API_KEY` requires an `Authorization: Bearer …` header. Use a dedicated, funded bundler EOA and one process/data file for that EOA. Account/paymaster prefunding still goes through EntryPoint. The bundler EOA pays the outer transaction up front and receives EntryPoint reimbursement as beneficiary.

## JSON-RPC

Send JSON-RPC 2.0 POST requests. These methods use ERC-7769's unpacked v0.7/v0.8 UserOperation fields; the contract call packs them into `PackedUserOperation`.

| Method | Parameters | Result |
| --- | --- | --- |
| `eth_chainId` | `[]` | Hex source-chain ID |
| `eth_supportedEntryPoints` | `[]` | Configured v0.8 EntryPoint |
| `eth_sendUserOperation` | `[operation, entryPoint]` | v0.8 UserOperation hash after composed preflight and acknowledged submission |
| `eth_estimateUserOperationGas` | `[operation, entryPoint, overrides?]` | `preVerificationGas`, `verificationGasLimit`, `callGasLimit`, and optional `paymasterVerificationGasLimit` |
| `eez_getUserOperationFeeQuote` | `[operation, entryPoint]` | Advisory fee caps from the cross-chain authorization call when `EEZ_COMPOSER_FEE_QUOTES=true` |
| `eth_getUserOperationByHash` | `[userOpHash]` | Saved operation and inclusion metadata, or `null` |
| `eth_getUserOperationReceipt` | `[userOpHash]` | Operation-specific success/gas/logs and complete outer receipt, or `null` |

For example:

```sh
curl http://127.0.0.1:4337 \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_supportedEntryPoints","params":[]}'
```

All RPC quantities use minimal hexadecimal encoding and byte arrays use even-length hex, including `0x` for empty bytes. Factory and paymaster field groups are validated. A submitted operation must contain its final gas fields, fees and signature. The returned UserOperation hash is distinct from the outer signed transaction hash. Lookup methods cover this bundler's persisted submissions, including after restart.

## Simulation and estimates

Ordinary `eth_call` on the composer ingress forwards to L1. This bundler therefore uses the composer's cross-chain `eth_estimateGas` to preflight the **real, unchanged `handleOps` transaction** before any submission. Signature validity, account creation, nonce, validity windows and prefunding are enforced by the canonical EntryPoint path. A simulation failure never falls back to assuming successful authorization or to a public RPC submission.

For gas estimates, `EEZBundlerSimulation.probe` invokes the canonical EntryPoint's `delegateAndRevert`. The delegate frame runs genuine v0.8 prepayment validation in the correct EntryPoint context and optionally account execution and paymaster `postOp`. It ignores returned signature/time-range validation data for estimation, and reverts all factory, nonce, deposit and application changes before the probe returns. The bundler searches validation and execution caps separately and rechecks their combination. This helper is never the destination of a submitted UserOperation transaction.

For Composer fee quotes, submit the gas-estimated operation with its dummy Honk proof. The bundler prices the AccountV08 authorization proxy call before the user approves the operation. This quote covers the authorization call, and Composer evaluates the full signed operation at admission.

Provide a correctly shaped stub signature. AccountV08 must be able to ABI-decode it as `HonkSignature`; permission fields should exercise the intended validation path. Match the final proof's byte length when estimating calldata overhead. Omitted fees default to zero for estimation. Supplied gas limits bound the search. Paymaster `postOp` gas is not estimated: supply `paymasterPostOpGasLimit` sufficient for the paymaster's behavior. Empty or omitted state overrides are accepted; nonempty overrides return an explicit unsupported error because current RollupX cross-chain estimation does not support them.

`preVerificationGas` includes single-operation transaction/ABI overhead and a conservative EIP-7623 calldata-floor allocation. The configured composer must account for its own composition charges. The default fee policy requires UserOperation fee caps at least as high as the source node's current fee recommendation; the outer transaction uses those same caps so its effective per-gas price is reimbursable. This policy does not establish a measured break-even price for all composer fees; tune service economics against the actual deployment before offering it as a paid service.

The helper uses the repo's existing AA dependency and delegates UserOperation hashing to the configured canonical EntryPoint. EEZ deployment artifacts are pinned by Foundry's `eez` profile to Solidity 0.8.28 and Cancun.

## Submission recovery

The bundler serializes EOA nonce allocation and saves signed transaction bytes atomically before broadcast. `DATA_FILE` is scoped to its chain, EntryPoint and EOA. Keep it across restarts. Only one process may hold its `.lock` file. After a crash, verify the process has stopped before removing a stale lock file.

After a timeout, retry the **identical UserOperation**, including signature bytes. It resubmits the same signed outer transaction and nonce. Startup and the periodic recovery loop also replay pending submissions in nonce order. Completed operation receipts come from the matching EntryPoint `UserOperationEvent`; an outer transaction's success alone is insufficient. Unconfirmed inclusion is checked for reorgs through `CONFIRMATION_BLOCKS` (default 12).

Replacements of pending account nonces, signature changes for an existing pending hash, automatic fee bumps and transaction cancellation are intentionally unsupported. If fees rise above an accepted operation's caps, it can remain queued until fees fall; operator intervention may be needed. Do not delete a pending record to make room: it is an EOA nonce reservation. Archive completed records when `MAX_RECORDS` is reached.

## Scope and checks

This implements the six standard bundler RPC methods for the controlled EEZ path. It does not join the canonical ERC-7562 public mempool, enforce its opcode/reputation policy, expose debug/admin RPCs, or support EIP-7702 authorization tuples or signature aggregators. It leaves the app, proof generation and client SDK unchanged.

```sh
bun run test
bun run typecheck
```

With Anvil on `PATH` (or `ANVIL_BIN` set to its executable), `bun run test:integration` starts an isolated local chain and exercises viem's bundler client against real EntryPoint v0.8, helper and test-account deployments. Build the `eez` Foundry profile first so the test can load those artifacts. This test does not connect to Ethereum mainnet or RollupX.

From `contracts/`, test Solidity with `FOUNDRY_PROFILE=eez forge test`. Local tests exercise RPC validation, packing, signing, persistence, nonce ordering and rollback behavior. Live RollupX composer acceptance and same-block execution of a real authorization proof remain an integration milestone; successful local probes do not establish live deployment support.

References: [ERC-7769](https://eips.ethereum.org/EIPS/eip-7769), [EntryPoint v0.8](https://github.com/eth-infinitism/account-abstraction/tree/v0.8.0), [RollupX composer ingress](https://github.com/eez-association/eez-rollupX/blob/9b3bc4ccb87f569a8ec297acfb23c788855fdb64/crates/eez-node/src/ingress.rs), [composed estimator](https://github.com/eez-association/eez-rollupX/blob/9b3bc4ccb87f569a8ec297acfb23c788855fdb64/crates/eez-node/src/ingress/estimate.rs).
