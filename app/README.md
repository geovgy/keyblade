# Keystore browser client

The app manages RollupX keystore signers and counterfactual AccountV08 accounts. It uses viem, wagmi, ConnectKit, TanStack Query and shadcn components. Proofs run locally in the browser. Deployment and live EEZ acceptance testing remain with the project owner.

## Local sandbox

Run `bun run sandbox` from the repository root to start Anvil, deploy the contracts and open the app. Use the pinned tools listed in the root README. [Sandbox quickstart](../README.md#run-the-local-sandbox)

## Configure an existing deployment

Run these commands from the repository root.

```sh
bun install --frozen-lockfile
bun run --cwd circuits build
cp app/.env.example app/.env.local
```

Fill the environment file from verified deployment records. Set `VITE_DEPLOYMENT_START_BLOCK` to the block where the registry was deployed so the app can reconstruct its full AccountSet history. Use the execution-chain **EEZ proxy** as the authorization address and the original RollupX registry as the source registry. WalletConnect is optional. Injected wallets work without a project ID.

`prepare:circuits` copies the compiled registry, authorization and passkey artifacts into generated, ignored `public/circuits` files. Development, production builds and app tests invoke it automatically. It also precomputes the account's public verification key, caches it by bytecode hash and backend version, and checks its hash against the checked-in Solidity verifier. Noir 1.0.0 and Barretenberg 6.0.0 use `verifierTarget: 'evm'` to match the checked-in ZK Honk verifiers. Legacy `keccak: true` produces incompatible non-ZK proofs. The prover initializes Noir's WASM assets explicitly and uses 2^20 BN254 setup points. It downloads public parameters from Aztec's CRS hosts and caches the decoded 64 MiB setup in memory and, when available, IndexedDB. A failed cache write does not block proving. Proofs still need substantial browser time and memory; test on a desktop browser.

For a frontend-only Vite session, run `bun run app`. Vite proxies `/rpc/bundler` when you set `BUNDLER_PROXY_URL`. Full onboarding also needs a same-origin `/api/registry` relay. Build the frontend and serve it with `app/server.ts` for the same-origin relay and RPC routes. Keep `BUNDLER_API_KEY` and `REGISTRY_RELAYER_PRIVATE_KEY` in the server environment. The fee endpoint must support the execution chain and the configured gas payment policy. [Environment variables](.env.example)

## Identity and signer history

Choose **Create wallet in browser** or **Use connected wallet**. The identity wallet signs a stable recovery message scoped to RollupX and its registry. The app reduces the signature's r/s halves to the circuit field and hashes them with Poseidon2. Repeating the signature recovers the same secret and keystore field address. If your wallet generates a different signature each time, use the original recovery file.

The first signer is an owner. If you created the wallet in the browser, choose **Create passkey** and then **Register first signer**. The temporary wallet signs the initial registration, and the app removes its key after confirmation. If you used an existing wallet, you can register a passkey or use the identity wallet as the first signer. Passkey registration derives the signer address from the P-256 public key and records the bundled circuit's verification key hash.

The app saves the passkey's credential ID, public key, and RP ID at enrollment so you can select it again if registration is interrupted. A recovery file backs up that metadata and the identity secret. The authenticator holds the passkey private key. To sign, return to the original RP site with an authenticator that has the credential.

In **Settings**, choose an active wallet or passkey owner under **Authorize with** to add, change, or revoke a signer. New signers can use an Ethereum wallet, the bundled passkey circuit, or a custom verification key. **Revoke** writes an empty configuration and nullifies the previous leaf. Keep a usable owner to manage the keystore after revocation. The app checks each saved signer's status against current registry state when you return.

Browser storage is scoped to the original identity wallet, RollupX chain and registry. Select that identity or import its backup while connecting a rotated ECDSA signer. Registry events do not contain complete signer configurations, so export recovery after every change. Exports contain the private secret, complete confirmed leaves, pending registry writes, archived drafts, saved account blindings and pending signed operations. Keep them private and backed up. Re-signing alone cannot reconstruct lost leaf configurations or random account blindings.

Imports validate commitments and merge history. A valid backup can replace a corrupt local record. Resolve pending registry receipts after reload: confirmed events supply actual epochs/indices, confirmed reverts are removed from pending, and ambiguous writes retain their full configuration. Unused drafts can be archived and rechecked if their wallet transaction confirms later.

## Accounts and transactions

**Save new account** samples a nonzero field blinding and reads AccountFactory's counterfactual address. It saves the blinding, blinded owner and EVM account address without deploying. Fund that address or configure supported Pimlico sponsorship. The first UserOperation includes factory calldata so EntryPoint deploys the account during execution.

Select a saved account and active wallet or passkey signer, then supply destination, ETH value and calldata. Passkey signing requires HTTPS or localhost and user verification. Approve one wallet or passkey prompt after gas estimation. Refreshing a pending proof follows the same process; retrying its saved signed bytes needs no new signature. Permissioned leaves require ABI-encoded `SignerPermission` bytes matching the saved permission hash, account, chain, time window and execution. See [the service API](src/lib/aa-api.md) for the exact signing pipeline.

Pimlico supplies fee quotes and optional sponsorship. The custom bundler estimates gas with a full-size dummy proof; simulation requires no signature or proof generation. Once gas and paymaster fields are final, preparation requests one wallet or passkey signature and generates the genuine execution proof. No signed field changes after that proof. The final operation is persisted before submission, and receipt handling checks operation-level success.

Opening a transaction builder with an available signer preloads its circuit, witness assets and public proof engine. Submission waits for any remaining setup before asking for the signature. Private witness execution and proof generation start only after approval. ECDSA authorization reuses the warmed engine and the precomputed account verification key. Passkey authorization warms the inner proof engine before its one assertion prompt, releases it before proving the account, and reuses the decoded public setup. Idle engines are released when the builder closes or its signing method changes; engines claimed by a transaction are released in its cleanup path.

After a timeout, retry the exact saved operation. **Refresh proof for same transaction** preserves sender, nonce, destination, value, calldata and factory intent while using fresh roots/fees/proofs. Both attempts remain saved until their nonce is consumed; either can confirm, and EntryPoint prevents both executing. The controlled bundler rejects replacements for an operation it already tracks. In that case retry the original or reconcile its receipt; refresh is useful for attempts rejected before acceptance, such as expired-root preflight failures. A confirmed execution failure consumes the nonce and clears those pending attempts. New transaction intent stays blocked while an account has unresolved attempts.

The dummy proof fails before the full verifier path. The app therefore applies a configurable verification floor and leaves the genuine, unchanged handleOps preflight as the final check. `VITE_VERIFICATION_GAS_FLOOR` defaults to 3,000,000, matching the bundler default; tune it for the deployed EEZ route and set `MAX_VERIFICATION_GAS` at least as high. The isolated direct-verifier test uses 5,000,000 because local Honk verification alone exceeds 4 million gas. This direct path is not a measurement of the EEZ proxy route.

## Revocation and registry roots

The app uses the physical leaf index from the registry event to build LeanIMT witnesses and derive revocation nullifiers. This includes leaves promoted past levels with a missing sibling. For account execution, `AccountAuthorization` supplies the registry's stored leaf count for the proof's roots, which binds the authorization to the correct path layout.

The app uses the current roots when it checks saved signers and builds new proofs. The registry still accepts retired roots for five minutes, so a proof against roots from before a revocation can remain usable during that window.

## Verification

From the repository root:

```sh
bun run test:app
bun run lint:app
bun run build:app
bun run test:bundler
bun run typecheck:bundler
bun run playwright install --only-shell chromium
bun run test:browser
FOUNDRY_PROFILE=eez forge test --root contracts
```

The app suite covers genuine Noir witness execution, registry reconstruction, recovery storage, viem/Pimlico RPC behavior, exact digest signing and pending operation recovery. The optional local integration starts isolated Anvil, installs EntryPoint and its SenderCreator, deploys real checked-in verifiers, registers a keystore with a fresh proof, then deploys/transacts a counterfactual account through the custom bundler:

```sh
FOUNDRY_PROFILE=eez forge build --root contracts
bun run --cwd app test:integration
```

It requires `anvil` on PATH (or `ANVIL_BIN`) and compiled circuits. Allow up to 30 minutes on slow machines. Optional `APP_PROOF_CACHE=/tmp/keystore-proof-cache` reuses test proofs keyed by compiled bytecode and complete witness inputs. Use a fresh cache after changing deployment fixtures. This test uses a single local chain and test ETH.
