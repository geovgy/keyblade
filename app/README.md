# Keystore browser client

The app manages RollupX keystore signers and counterfactual AccountV08 accounts. It uses viem, wagmi, ConnectKit, TanStack Query and shadcn components. Proofs run locally in the browser. Deployment and live EEZ acceptance testing remain with the project owner.

## Setup

Use Bun, Nargo 1.0.0 and the repository's initialized submodules. From the repository root:

```sh
bun install --frozen-lockfile
bun run --cwd circuits build
cp app/.env.example app/.env.local
```

Fill the environment file from verified deployment records, then run `bun run app`. No production addresses or chain IDs are supplied. `VITE_DEPLOYMENT_START_BLOCK` must include the registry deployment; reconstruction requires complete AccountSet history. The execution-chain authorization address is the **EEZ proxy**, while registry and source chain metadata refer to RollupX. WalletConnect is optional; injected wallets work without a project ID.

`prepare:circuits` copies the compiled registry, authorization and passkey artifacts into generated, ignored `public/circuits` files. Development, production builds and app tests invoke it automatically. It also precomputes the account's public verification key, caches it by bytecode hash and backend version, and checks its hash against the checked-in Solidity verifier. Noir 1.0.0 and Barretenberg 6.0.0 use `verifierTarget: 'evm'` to match the checked-in ZK Honk verifiers. Legacy `keccak: true` produces incompatible non-ZK proofs. The prover initializes Noir's WASM assets explicitly and uses 2^20 BN254 setup points. It downloads public parameters from Aztec's CRS hosts and caches the decoded 64 MiB setup in memory and, when available, IndexedDB. A failed cache write does not block proving. Proofs still need substantial browser time and memory; test on a desktop browser.

Set `VITE_BUNDLER_URL=/rpc/bundler`, plus server-only `BUNDLER_PROXY_URL` and optional `BUNDLER_API_KEY`, for local development. Production hosting needs an equivalent same-origin reverse proxy. Never put the bundler API secret in a `VITE_` variable. The Vite proxy is development-only. Pimlico's browser endpoint must support the configured execution chain and account/paymaster policy.

## Identity and signer history

Connect a wallet and choose **Recover identity**. A stable message scoped to RollupX and its registry produces the recovery signature. The app hashes its r/s halves, reduced to the circuit field, with Poseidon2; it excludes the recovery byte. Repeating the same signature recovers the same secret and keystore field address. Recovery verifies the signer and refuses to overwrite an existing identity with a different secret. Wallets that produce different signatures for the same message require the original backup.

The initial nonce-nullifier lookup controls the persistent registration prompt. Initial registration locks the signer address to the identity wallet and keeps owner/ECDSA enabled with no authorization proof. An active ECDSA owner can add or update signers; delete writes zero address, zero hashes and both flags false. Removing the last usable owner can prevent further management. The authorization selector offers ECDSA, the bundled passkey circuit, or a custom verification key. Choose **Passkey**, then **Create passkey** to enroll with your device. Registration derives the 20-byte signer address from the P-256 public key, disables ECDSA, and supplies the bundled circuit’s VK hash. Credential ID, public key and RP ID are saved immediately in scoped recovery data, including if registration is cancelled; choose that saved passkey to retry. Export recovery to back up this metadata and the identity secret. The private key stays in the authenticator: importing recovery does not recreate it, and signing requires the original RP site and a device with the passkey. Choose a passkey owner under **Authorize signer changes with** to manage signers without a connected wallet. Initial identity recovery and bootstrap still require the identity wallet.

Browser storage is scoped to the original identity wallet, RollupX chain and registry. Select that identity or import its backup while connecting a rotated ECDSA signer. Registry events do not contain complete signer configurations, so export recovery after every change. Exports contain the private secret, complete confirmed leaves, pending registry writes, archived drafts, saved account blindings and pending signed operations. Keep them private and backed up. Re-signing alone cannot reconstruct lost leaf configurations or random account blindings.

Imports validate commitments and merge history. A valid backup can replace a corrupt local record. Resolve pending registry receipts after reload: confirmed events supply actual epochs/indices, confirmed reverts are removed from pending, and ambiguous writes retain their full configuration. Unused drafts can be archived and rechecked if their wallet transaction confirms later.

## Accounts and transactions

**Save new account** samples a nonzero field blinding and reads AccountFactory's counterfactual address. It saves the blinding, blinded owner and EVM account address without deploying. Fund that address or configure supported Pimlico sponsorship. The first UserOperation includes factory calldata so EntryPoint deploys the account during execution.

Select a saved account and active wallet or passkey signer, then supply destination, ETH value and calldata. Passkey signing requires HTTPS or localhost and user verification. Approve one wallet or passkey prompt after gas estimation. Refreshing a pending proof follows the same process; retrying its saved signed bytes needs no new signature. Permissioned leaves require ABI-encoded `SignerPermission` bytes matching the saved permission hash, account, chain, time window and execution. See [the service API](src/lib/aa-api.md) for the exact signing pipeline.

Pimlico supplies fee quotes and optional sponsorship. The custom bundler estimates gas with a full-size dummy proof; simulation requires no signature or proof generation. Once gas and paymaster fields are final, preparation requests one wallet or passkey signature and generates the genuine execution proof. No signed field changes after that proof. The final operation is persisted before submission, and receipt handling checks operation-level success.

Opening a transaction builder with an available signer preloads its circuit, witness assets and public proof engine. Submission waits for any remaining setup before asking for the signature. Private witness execution and proof generation start only after approval. ECDSA authorization reuses the warmed engine and the precomputed account verification key. Passkey authorization warms the inner proof engine before its one assertion prompt, releases it before proving the account, and reuses the decoded public setup. Idle engines are released when the builder closes or its signing method changes; engines claimed by a transaction are released in its cleanup path.

After a timeout, retry the exact saved operation. **Refresh proof for same transaction** preserves sender, nonce, destination, value, calldata and factory intent while using fresh roots/fees/proofs. Both attempts remain saved until their nonce is consumed; either can confirm, and EntryPoint prevents both executing. The controlled bundler rejects replacements for an operation it already tracks. In that case retry the original or reconcile its receipt; refresh is useful for attempts rejected before acceptance, such as expired-root preflight failures. A confirmed execution failure consumes the nonce and clears those pending attempts. New transaction intent stays blocked while an account has unresolved attempts.

The dummy proof fails before the full verifier path. The app therefore applies a configurable verification floor and leaves the genuine, unchanged handleOps preflight as the final check. `VITE_VERIFICATION_GAS_FLOOR` defaults to 3,000,000, matching the bundler default; tune it for the deployed EEZ route and set `MAX_VERIFICATION_GAS` at least as high. The isolated direct-verifier test uses 5,000,000 because local Honk verification alone exceeds 4 million gas. This direct path is not a measurement of the EEZ proxy route.

## Existing circuit limitation

`circuits/circuits/lib/shared/src/merkle.nr` consumes an index bit only for nonzero siblings, while the same index determines the revocation nullifier. Some unpaired LeanIMT paths therefore need a compressed index different from their physical event index. The app rejects these witnesses and explains that registry growth may make a usable path available.

This client guard does **not** repair the on-chain circuit issue: a genuine Noir regression shows a revoked physical leaf at index 2 can authorize using compressed index 1 in a three-leaf tree. Arbitrary external proof generators remain able to exploit that mismatch. Circuits and generated verifiers were left unchanged under the requested scope; this needs a separate circuit/verifier correction before relying on revocation security. The only contract change here is `ROOT_VALIDITY_DURATION = 5 minutes`.

## Verification

From the repository root:

```sh
bun run test:app
bun run lint:app
bun run build:app
bun run test:bundler
bun run typecheck:bundler
FOUNDRY_PROFILE=eez forge test --root contracts
```

The app suite covers genuine Noir witness execution, registry reconstruction, recovery storage, viem/Pimlico RPC behavior, exact digest signing and pending operation recovery. The optional local integration starts isolated Anvil, installs EntryPoint and its SenderCreator, deploys real checked-in verifiers, registers a keystore with a fresh proof, then deploys/transacts a counterfactual account through the custom bundler:

```sh
FOUNDRY_PROFILE=eez forge build --root contracts
bun run --cwd app test:integration
```

It requires `anvil` on PATH (or `ANVIL_BIN`) and compiled circuits. Allow up to 30 minutes on slow machines. Optional `APP_PROOF_CACHE=/tmp/keystore-proof-cache` reuses test proofs keyed by compiled bytecode and complete witness inputs; use a fresh cache after changing deployment fixtures. It never contacts a live EEZ environment or spends real funds. Cross-chain composition, production sponsorship and live deployment are step 7 and remain untested here.
