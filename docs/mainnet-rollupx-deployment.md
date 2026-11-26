# Deploy Keyblade on Ethereum mainnet and RollupX

**You fund one wallet on Ethereum mainnet. I handle both deployments and configure the app and bundler.**

1. **Prepare the wallets and deployment settings.** I generate a deployer, a separate bundler wallet, and a separate registry relayer wallet. I confirm the RPCs, the EEZ L1 composer ingress, the RollupX chain ID and EEZ protocol ID, the mainnet EEZ manager, and EntryPoint v0.8. I send you the deployer’s public address and the funding amount.

2. **Deploy the RollupX contracts through the composer.** Once funded and authorized, I run `DeployRollupXViaComposer.ts`. It creates the factory proxy on mainnet, then uses the composer to deploy the RollupX libraries, Poseidon2, verifiers, registry, and authorization contract. The deployer pays on Ethereum. The earlier unsigned probes couldn’t quote the two verifiers or the registry, so this route still needs those quotes to succeed before the runner can submit those calls. I record the deployed addresses and the registry’s RollupX deployment block. [Composer runner](../contracts/script/deploy/DeployRollupXViaComposer.ts)

3. **Deploy the Ethereum contracts.** I pass the RollupX registry and authorization addresses to `DeployEEZ.runMainnet()`. It creates their mainnet proxies and deploys the account implementation, account factory, and bundler simulation helper. [Deployment script](../contracts/script/deploy/DeployEEZ.s.sol)

4. **Fund and configure the bundler.** From the funded deployer, I transfer the agreed operating balance to the bundler wallet on Ethereum. I configure chain ID `1`, a regular mainnet RPC for reads and receipts, the L1 composer ingress for estimates and submissions, the EntryPoint and simulation helper addresses, and a separate operation data file. [Bundler config](../bundler/.env.example)

5. **Fund and configure the app server.** I bridge the agreed relayer balance from Ethereum to RollupX so it can pay for registrations and updates. I disable `LOCAL_DEMO` and configure both RPCs, the fee provider, the bundler endpoint, and the relayer key with the new RollupX registry address and chain ID. [App server](../app/server.ts)

6. **Build the frontend and restart the services.** I disable `VITE_LOCAL_DEMO`, set both chain IDs, the RollupX registry and deployment block, and the mainnet proxy, factory, implementation, and EntryPoint addresses. I build and install the frontend, then restart the bundler and app. The rollout ends at restart, with no smoke test. [Frontend config](../app/src/lib/config.ts) · [App deployment configuration](../app/README.md#configure-an-existing-deployment)
