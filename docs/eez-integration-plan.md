# EEZ integration plan

## Current delivery

Step 1 is confirmed by the project owner: use EEZ's RollupX devnet and composer. Steps 2–4 are implemented as [split deployment](../contracts/script/deploy/DeployEEZ.s.sol), a [rollback-only gas simulation helper](../contracts/src/aa/simulation/EEZBundlerSimulation.sol), and the [TypeScript/viem bundler workspace](../bundler/README.md). Deployment and live composer acceptance remain operational/integration checks. Step 5 and the app are explicitly deferred.

## Target architecture

Ethereum mainnet hosts EntryPoint v0.8, AccountV08, AccountFactory, and the EEZ proxy representing RollupX's AccountAuthorization. RollupX hosts AccountRegistry, AccountAuthorization, Poseidon2, and both generated Honk verifiers.

AccountV08 calls the local authorization proxy using STATICCALL. The EEZ composer simulates AccountAuthorization.verifyAuth on RollupX and prepares an attested result. EEZ verifies the batch on mainnet before EntryPoint.handleOps executes in the same L1 block. The static read resolves that result without delivering a new RollupX transaction.

The authorization circuit and its seven public inputs remain unchanged. AccountV08.verifier must contain the mainnet proxy address, not the raw RollupX authorization address. Its registry address and source EVM chain ID are metadata; EEZ routing uses a separate protocol rollup ID.

## 1. Confirm the live EEZ environment — confirmed

Use EEZ's RollupX devnet and its composer, accepting the devnet trust assumptions. Keep deployment addresses, protocol rollup ID, EVM chain IDs and composer endpoints configurable and verify them at startup/deployment. Mainnet is the execution chain; RollupX is the authorization chain.

## 2. Split deployment — current implementation scope

Add a separate deployment script based on the existing scripts. Deploy the registry, authorization and verifier dependencies on RollupX first. On mainnet, create or reuse the EEZ authorization proxy, then deploy the AccountV08 implementation and factory. Preserve existing scripts.

The deployment must check expected chain IDs, dependencies and EEZ proxy identity. Record the resulting addresses for the bundler and clients. Existing account clones cannot change immutable verifier configuration and require a migration if they point to an old implementation.

Composer ingress may transport supported deployment transactions, but transport does not make a local CREATE execute on another chain. Use explicit chain-specific phases unless the deployed EEZ interface documents a remote deployment flow. Cross-chain proxy creation is an ordinary mainnet EEZ call and must precede static authorization reads.

## 3. Prepare authorization through the composer — current implementation scope

Submit signed mainnet handleOps transactions through the EEZ composer's L1 ingress. The composer owns remote simulation, result attestation, batch posting and same-block ordering. The application bundler does not invent static entries or attest authorization itself.

The prepared result binds the actual mainnet account address, RollupX authorization target, static flag and exact verifyAuth calldata, including the proof. Pin the RollupX state root, which differs from the registry's auth.rootsHash. Registry and Honk calls are local to RollupX; no cross-chain callbacks or ETH transfer are needed for authorization.

Treat simulation as a separate capability from signed-transaction ingress: a forwarding RPC may expose submission while forwarding eth_call and eth_estimateGas to an ordinary L1 node. A simulation failure must be returned to the caller, never interpreted as successful authorization.

## 4. Custom ERC-4337 bundler — current implementation scope

Create a Bun/TypeScript workspace using viem. PRIVATE_KEY identifies the EOA that signs and pays for mainnet handleOps transactions. Use the controlled EEZ route, outside the canonical public ERC-7562 mempool: EEZ's block-dependent validation is incompatible with that mempool's opcode rules.

Expose the ERC-7769 methods eth_sendUserOperation, eth_estimateUserOperationGas, eth_getUserOperationByHash, eth_getUserOperationReceipt, eth_supportedEntryPoints and eth_chainId for EntryPoint v0.8. Validate RPC fields and simulate before accepting a submission; preserve the signed operation, serialize EOA nonce allocation, submit through the composer and return the UserOperation hash rather than the outer transaction hash. Retrieve inclusion and operation-level success from EntryPoint events.

Configure the supported composer simulation path explicitly. RollupX's current ingress composes eth_estimateGas while forwarding ordinary eth_call; cross-chain state overrides are unsupported. EEZBundlerSimulation therefore uses canonical EntryPoint.delegateAndRevert to run estimation-only stub-signature probes with complete rollback. Actual submission preflights unchanged handleOps, with genuine signature checks. Estimate validation and execution separately, account for calldata overhead, and return structured failures when the backend cannot perform the required composed simulation. Keep resource limits and a bounded/persistent record of submissions. Do not expose debug APIs by default.

## 5. Client proof and UserOperation pipeline — deferred

Do not change circuits, SDK helpers or app in this implementation. Later, reconstruct RollupX registry and nullifier witnesses, calculate counterfactual addresses, finalize gas/fee fields and EntryPoint's UserOperation hash, generate authorization proofs and encode HonkSignature. Align older SDK shapes with the current circuit. Signed UserOperation field changes require a fresh proof.

## 6. Freshness and signature policy — remaining

AccountRegistry accepts retired roots for 300,000 seconds (about 3.5 days). Decide whether that revocation delay is intended. Keep authorization root expiry distinct from EEZ's same-block/root-pin validity. Use EntryPoint's mainnet nonce and hash for UserOperation replay protection; read-only verification does not consume authorization nullifiers.

ERC-1271 callers need separate coverage and a composed simulation/prepared-entry path. An arbitrary ordinary eth_call is not guaranteed to have an EEZ result available.

## 7. Cross-chain acceptance tests — remaining

Existing local tests cover genuine auth proofs and EntryPoint execution but not live EEZ composition. Add real proxy/manager tests for owner and permissioned UserOperations, counterfactual creation, missing entries, altered inputs/callers/targets, expired roots, queue replacement, root advancement, delayed inclusion and nonce replay. An authorization failure must prevent execution.

First live milestone: one real owner-authorized UserOperation transfers a small test amount on mainnet using RollupX authorization and the controlled bundler. Then expand permission and failure coverage. Live deployment and funded transaction execution are separate operational steps from adding the scripts and service.

## References

- [EEZ static entries](https://docs.eez.io/static-entry.md)
- [EEZ core protocol](https://docs.eez.io/core-protocol-spec.md)
- [EEZ integration boundaries](https://docs.eez.io/integration-boundaries.md)
- [RollupX composer reference](https://github.com/eez-association/eez-rollupX)
- [ERC-7769 bundler JSON-RPC API](https://eips.ethereum.org/EIPS/eip-7769)
- [ERC-7562 validation scope rules](https://eips.ethereum.org/EIPS/eip-7562)
- [RollupX dashboard](https://rollupx.eez.dev/dashboard)
