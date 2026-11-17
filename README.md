# EEZ keystore accounts

The browser app manages keystore signers on RollupX and counterfactual AccountV08 accounts on an execution chain. The controlled ERC-4337 bundler submits UserOperations through the EEZ composer.

- [App setup, recovery, and local checks](app/README.md)
- [Bundler configuration](bundler/README.md)
- [EEZ integration plan](docs/eez-integration-plan.md)

Use Bun, Nargo **1.0.0**, and Foundry. From the repository root:

```sh
bun install
bun run --cwd circuits build
cp app/.env.example app/.env.local
# Fill in the verified deployment addresses and endpoints.
bun run app
```

The app copies compiled circuits into `app/public/circuits` before development and production builds. The generated files remain untracked. Its prover uses Noir 1.0.0 and Barretenberg 6.0.0 with the `evm` verifier target to match the checked-in ZK Honk verifiers. The bundled [passkey authorization circuit](circuits/circuits/main/passkey_auth/README.md) uses `noir-recursive`; its VK hash is available when registering a signer.

```sh
bun run test:app
bun run lint:app
bun run build:app
bun run test:bundler
bun run typecheck:bundler
```

The app README also describes isolated Anvil checks using real proofs. Deployment and live EEZ acceptance are separate steps for the operator.
