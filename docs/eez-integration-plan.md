# EEZ integration plan

## Current delivery

Step 1 is confirmed by the project owner: use EEZ's RollupX devnet and composer. Steps 2–4 are implemented as [split deployment](../contracts/script/deploy/DeployEEZ.s.sol), a [rollback-only gas simulation helper](../contracts/src/aa/simulation/EEZBundlerSimulation.sol), and the [TypeScript/viem bundler workspace](../bundler/README.md). Deployment and live composer acceptance remain operational/integration checks. Step 5 is implemented in the [browser client](../app/README.md): local identity and witness recovery, signer management, counterfactual accounts, and the custom-bundler/Pimlico UserOperation pipeline. Step 6 changes only the registry root lifetime to five minutes. Step 7 remains with the project owner; no live deployment or cross-chain acceptance is claimed.

## Target architecture

Ethereum mainnet hosts EntryPoint v0.8, AccountV08, AccountFactory, and the EEZ proxy representing RollupX's AccountAuthorization. RollupX hosts AccountRegistry, AccountAuthorization, Poseidon2, and both generated Honk verifiers.

AccountV08 calls the local authorization proxy using STATICCALL. The EEZ composer simulates AccountAuthorization.verifyAuth on RollupX and prepares an attested result. EEZ verifies the batch on mainnet before EntryPoint.handleOps executes in the same L1 block. The static read resolves that result without delivering a new RollupX transaction.

The authorization circuit and its seven public inputs remain unchanged. AccountV08.verifier must contain the mainnet proxy address, not the raw RollupX authorization address. Its registry address and source EVM chain ID are metadata; EEZ routing uses a separate protocol rollup ID.

## 1. Confirm the live EEZ environment — confirmed

Use EEZ's RollupX devnet and its composer, accepting the devnet trust assumptions. Keep deployment addresses, protocol rollup ID, EVM chain IDs and composer endpoints configurable and verify them at startup/deployment. Mainnet is the execution chain; RollupX is the authorization chain.

## 2. Split deployment — current implementation scope

Add a separate deployment script based on the existing scripts. Deploy the registry, authorization and verifier dependencies on RollupX first. On mainnet, create or reuse the EEZ authorization proxy, then deploy the AccountV08 implementation and factory. Preserve existing scripts.

The deployment must check expected chain IDs, dependencies and EEZ proxy identity. Record the resulting addresses for the bundler and clients. Existing account clones cannot change immutable verifier configuration and require a migration if they point to an old implementation.

The direct RollupX phase uses the existing standard CREATE2 deployer at `0x4e59b44847b379578588920cA78FbF26c0B4956C`, without a Safe singleton dependency; mainnet retains the Safe factory. The optional [composer deployment runner](../contracts/script/deploy/DeployRollupXViaComposer.ts) reuses Forge's linked RollupX CREATE2 plan and calls that factory through its mainnet EEZ proxy. It pays on mainnet, quotes each remote call with the composer's compact fee API, and checks the destination code after inclusion. It needs no RollupX balance for deployment. This is an explicit remote factory call, not an L1 CREATE being relocated. Factory proxy creation precedes remote deployment; registry/authorization proxy creation precedes account deployment. See [deployment instructions and validation limits](../contracts/README.md#rollupx-deployment-paid-from-ethereum-through-the-composer). Live execution of this application's full deployment through the composer remains an integration check.

## 3. Prepare authorization through the composer — current implementation scope

Submit signed mainnet handleOps transactions through the EEZ composer's L1 ingress. The composer owns remote simulation, result attestation, batch posting and same-block ordering. The application bundler does not invent static entries or attest authorization itself.

The prepared result binds the actual mainnet account address, RollupX authorization target, static flag and exact verifyAuth calldata, including the proof. Pin the RollupX state root, which differs from the registry's auth.rootsHash. Registry and Honk calls are local to RollupX; no cross-chain callbacks or ETH transfer are needed for authorization.

Treat simulation as a separate capability from signed-transaction ingress: a forwarding RPC may expose submission while forwarding eth_call and eth_estimateGas to an ordinary L1 node. A simulation failure must be returned to the caller, never interpreted as successful authorization.

## 4. Custom ERC-4337 bundler — current implementation scope

Create a Bun/TypeScript workspace using viem. PRIVATE_KEY identifies the EOA that signs and pays for mainnet handleOps transactions. Use the controlled EEZ route, outside the canonical public ERC-7562 mempool: EEZ's block-dependent validation is incompatible with that mempool's opcode rules.

Expose the ERC-7769 methods eth_sendUserOperation, eth_estimateUserOperationGas, eth_getUserOperationByHash, eth_getUserOperationReceipt, eth_supportedEntryPoints and eth_chainId for EntryPoint v0.8. Validate RPC fields and simulate before accepting a submission; preserve the signed operation, serialize EOA nonce allocation, submit through the composer and return the UserOperation hash rather than the outer transaction hash. Retrieve inclusion and operation-level success from EntryPoint events.

Configure the supported composer simulation path explicitly. RollupX's current ingress composes eth_estimateGas while forwarding ordinary eth_call; cross-chain state overrides are unsupported. EEZBundlerSimulation therefore uses canonical EntryPoint.delegateAndRevert to run estimation-only stub-signature probes with complete rollback. Actual submission preflights unchanged handleOps, with genuine signature checks. Estimate validation and execution separately, account for calldata overhead, and return structured failures when the backend cannot perform the required composed simulation. Keep resource limits and a bounded/persistent record of submissions. Do not expose debug APIs by default.

## 5. Client proof and UserOperation pipeline — implemented

The app connects viem/wagmi wallets through ConnectKit and derives a local nullifying secret from the recovery signature's r/s halves with Poseidon2. It reconstructs RollupX registry and nullifier witnesses, retains full leaf history, and supports registration, addition, update and deletion of signers. AccountFactory address reads save counterfactual AccountV08 accounts before deployment. TanStack Query coordinates reusable reads and mutations; shadcn primitives provide the UI.

Pimlico supplies fee quotes and optional sponsorship. The controlled bundler estimates and submits operations. The browser signs and proves the exact EntryPoint v0.8 digest after gas/paymaster finalization, durably saves pending operations, and includes factory calldata only when deployment is needed. Proof refresh preserves the original intent and nonce. The checked-in ZK Honk verifiers require Barretenberg's `verifierTarget: 'evm'`; legacy `keccak: true` produces a different proof format.

An existing circuit issue affects some unpaired LeanIMT paths: compressed path indices differ from the physical index used by revocation nullifiers. The app rejects those witnesses. A genuine Noir regression demonstrates that this guard does not fix the underlying verifier's acceptance of externally generated proofs using the wrong revocation index. Circuits and generated verifiers are unchanged as requested; see the app README before deploying.

## 6. Freshness and signature policy — root lifetime corrected

AccountRegistry now accepts retired roots for `5 minutes` (300 seconds), correcting the 300,000-second typo. This is the only contract change in this implementation. Keep authorization root expiry distinct from EEZ's same-block/root-pin validity. Use EntryPoint's mainnet nonce and hash for UserOperation replay protection; read-only verification does not consume authorization nullifiers.

ERC-1271 callers need separate coverage and a composed simulation/prepared-entry path. An arbitrary ordinary eth_call is not guaranteed to have an EEZ result available.

## 7. Cross-chain acceptance tests — reserved for project owner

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
