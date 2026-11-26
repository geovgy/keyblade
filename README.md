![Keyblade wordmark with the crossed-key logo](docs/keyblade-cover.png)

**Keyblade is an anonymous cross-chain keystore built on EEZ letting you manage signing keys and permissions in private and use them to control stealth accounts.**

This proof of concept targets EEZ’s RollupX devnet to keep UltraHonk zero-knowledge proof verification costs low. The keystore registry on RollupX verifies proofs for key rotations, and stealth accounts use an EEZ proxy on the execution chain to validate ERC-4337 UserOperation signatures. [EEZ walkthrough](https://docs.eez.io/eez-walkthrough) · [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337)

Signer registrations and updates use the same proof-based registry call. Both publish a commitment and nullifiers. The proof keeps the account address private and hides whether the write was a registration or an update.

Signers can be keystore owners or have limited signing permissions scoped by account, chain, time window, and allowed calls. To authorize a UserOperation, a stealth account enforces those permissions and verifies a zero-knowledge proof that an active signer approved the operation. The proof keeps the signer’s address private and recursively verifies a spend auth proof as the signer's authorization, allowing any arbitrary auth method such as passkeys or other custom methods. Ethereum signatures via `ecrecover` are also accepted as a fallback when optionally enabled for that signer.

- [App setup, recovery, and local checks](app/README.md)
- [Bundler configuration](bundler/README.md)
- [EEZ integration plan](docs/eez-integration-plan.md)
- [Mainnet and RollupX deployment](docs/mainnet-rollupx-deployment.md)

## Run the local sandbox

Put Git, Node.js **24.22.1**, Bun **1.4.4**, Nargo **1.0.0**, and Foundry **1.8.5** on your PATH. CI uses these versions. [Node.js](https://nodejs.org/dist/v24.22.1/) · [Bun](https://github.com/oven-sh/bun/releases/tag/bun-v1.4.4) · [Nargo](https://github.com/noir-lang/noir/releases/tag/v1.0.0) · [Foundry](https://github.com/foundry-rs/foundry/releases/tag/v1.8.5)

Run this command from the root of a fresh clone.

```sh
bun run sandbox
```

The command initializes submodules, installs locked dependencies, and compiles all three circuits. It starts a fresh Anvil chain (31337), deploys EntryPoint v0.8, the keystore contracts and their checked-in Honk verifiers, then starts the bundler and app server. The app uses same-origin RPCs, a registry relay at `/api/registry`, and a local faucet. The first build downloads dependencies and public proving parameters.

The command prints the localhost URL and opens it when a desktop browser opener is available. Use `bun run sandbox --no-open` for headless runs, or set `SANDBOX_PORT` to choose the app port. Ctrl-C stops the services and discards the chain.

## Create a keystore

Choose **Create wallet in browser** or connect an existing Ethereum wallet. With a browser-created wallet, enroll a passkey and click **Register first signer**. The setup wallet authorizes that registration once and the app discards its key after confirmation. With an existing wallet, you can choose a passkey or the identity wallet as your first owner.

Once your signer is confirmed, create a stealth account. In the sandbox, use the faucet under **Settings** to fund its address before sending ETH. Export a recovery file after changes and keep access to the original passkey on its site. [Identity and recovery details](app/README.md#identity-and-signer-history)

In **Settings**, an active owner can change or revoke a signer configuration. A confirmed change or revocation nullifies the previous registry leaf. The app checks signer status against current registry state. The registry accepts proofs against retired roots for five minutes. [Revocation and registry roots](app/README.md#revocation-and-registry-roots)

## Checks

```sh
bun install --frozen-lockfile
bun run --cwd circuits build
(cd circuits && bun test)
bun run test:app
bun run lint:app
bun run build:app
bun run test:bundler
bun run typecheck:bundler
bun run playwright install --only-shell chromium
bun run test:browser
```

The browser smoke test starts the sandbox, enrolls a passkey in Chromium, submits a registration proof through the relay, and checks the confirmed signer after reload. The isolated app integration also proves an ERC-4337 transfer. [Integration commands](app/README.md#verification)
