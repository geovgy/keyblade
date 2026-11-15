import { useQueryClient } from "@tanstack/react-query";
import { registryQueryKey } from "./hooks/useRegistry";
import { useState } from "react";
import { errorText } from "./lib/errors";
import { ConnectKitButton } from "connectkit";
import { useAccount, useSignMessage } from "wagmi";
import { config, missingConfig } from "./lib/config";
import { LocalDemo } from "./components/LocalDemo";
import { recoveryMessage, verifyRecoveryIdentity } from "./lib/wallet";
import {
  readRecovery,
  saveRecovery,
  parseRecovery,
  importRecovery,
  localIdentities,
} from "./lib/storage";
import { Button } from "./components/button";
import "./App.css";
import { RegistryPanel } from "./components/registry-panel";
import type { KeystoreIdentity } from "./lib/keystore";
export default function App() {
  const queryClient = useQueryClient();
  const { address } = useAccount();
  const { signMessageAsync } = useSignMessage();
  const [status, setStatus] = useState("");
  const [identity, setIdentity] = useState<KeystoreIdentity | undefined>(() =>
    config.registry && config.rollupChainId
      ? localIdentities(config.rollupChainId, config.registry)[0]?.identity
      : undefined,
  );
  const identities =
    config.registry && config.rollupChainId
      ? localIdentities(config.rollupChainId, config.registry)
      : [];
  const scope =
    identity && config.registry && config.rollupChainId
      ? {
          wallet: identity.ethAddress,
          registry: config.registry,
          chainId: config.rollupChainId,
        }
      : undefined;
  async function unlock() {
    if (!config.registry || !config.rollupChainId || !address) return;
    const scope = {
      wallet: address,
      registry: config.registry,
      chainId: config.rollupChainId,
    };
    try {
      const message = recoveryMessage(scope.chainId, scope.registry);
      const signature = await signMessageAsync({
        message,
        account: scope.wallet,
      });
      const data = readRecovery(scope);
      const recovered = await verifyRecoveryIdentity(
        scope.wallet,
        message,
        signature,
        data.identity,
      );
      data.identity = recovered;
      saveRecovery(data);
      await queryClient.invalidateQueries({
        queryKey: registryQueryKey(scope),
      });
      setIdentity(recovered);
      setStatus(
        "Identity recovered. Export a recovery file after each registry change.",
      );
    } catch (error) {
      setStatus(errorText(error));
    }
  }
  function exportData() {
    if (!scope) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(readRecovery(scope), null, 2)], {
        type: "application/json",
      }),
    );
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "keystore-recovery.json";
    anchor.click();
    URL.revokeObjectURL(url);
  }
  return (
    <div className="shell">
      <header>
        <div className="brand">
          <span>◈</span> keystore
        </div>
        <ConnectKitButton />
      </header>
      <main>
        <div className="intro">
          <div className="eyebrow">Private authorization · EEZ</div>
          <h1>Keystore accounts.</h1>
          <p>
            Manage authorization on RollupX and accounts on your execution
            chain. Proofs are created in your browser.
          </p>
        </div>
        {config.localDemo && <LocalDemo />}
        {missingConfig.length > 0 && (
          <div className="panel notice">
            Setup required: {missingConfig.join(", ")}. Configure the app
            environment with verified deployment values.
          </div>
        )}
        <div className="grid">
          <section className="panel">
            <div className="eyebrow">01 / Identity</div>
            <h2>Your private keystore</h2>
            <p>
              Recover your identity with a stable wallet signature. Keep this
              browser’s recovery file secure: it contains private identity
              material and complete configuration history.
            </p>
            <div className="stack">
              <Button
                disabled={!address || !config.registry || !config.rollupChainId}
                onClick={unlock}
              >
                Recover identity
              </Button>
              <label>
                Local identity
                <select
                  value={identity?.ethAddress.toLowerCase() ?? ""}
                  onChange={(e) =>
                    setIdentity(
                      identities.find(
                        (d) =>
                          d.identity?.ethAddress.toLowerCase() ===
                          e.target.value.toLowerCase(),
                      )?.identity,
                    )
                  }
                >
                  <option value="">Select identity</option>
                  {identities.map((d) => (
                    <option
                      key={d.scope.wallet.toLowerCase()}
                      value={d.scope.wallet.toLowerCase()}
                    >
                      {d.scope.wallet}
                    </option>
                  ))}
                </select>
              </label>
              {identity && (
                <div className="mono">
                  Account field: {identity.accountAddress}
                </div>
              )}
              <div className="row">
                <Button
                  className="secondary"
                  disabled={!scope}
                  onClick={exportData}
                >
                  Export recovery
                </Button>
                <label>
                  Import recovery
                  <input
                    type="file"
                    accept="application/json"
                    disabled={!config.registry || !config.rollupChainId}
                    onChange={async (event) => {
                      const file = event.target.files?.[0];
                      if (!file || !config.registry || !config.rollupChainId)
                        return;
                      try {
                        const raw = await file.text();
                        const imported = JSON.parse(raw);
                        if (
                          imported.scope?.chainId !== config.rollupChainId ||
                          imported.scope?.registry?.toLowerCase() !==
                            config.registry.toLowerCase()
                        )
                          throw new Error("Recovery deployment mismatch");
                        const data = parseRecovery(raw, imported.scope);
                        importRecovery(data);
                        await queryClient.invalidateQueries({
                          queryKey: registryQueryKey(data.scope),
                        });
                        setIdentity(readRecovery(data.scope).identity);
                        setStatus("Recovery imported");
                      } catch (error) {
                        setStatus(errorText(error));
                      }
                    }}
                  />
                </label>
              </div>
            </div>
          </section>
          <section className="panel">
            <div className="eyebrow">02 / Authorization</div>
            <h2>Registry & accounts</h2>
            <p>
              Registry writes require RollupX. Account operations require your
              execution chain.
            </p>
            <p>
              Identity recovery unlocks the registry workflow. Deployment
              addresses must be explicitly configured before connecting to
              deployed contracts.
            </p>
          </section>
        </div>
        {scope &&
          identity &&
          identity.ethAddress.toLowerCase() === scope.wallet.toLowerCase() && (
            <RegistryPanel
              key={`${scope.chainId}:${scope.registry.toLowerCase()}:${scope.wallet.toLowerCase()}`}
              scope={scope}
              identity={identity}
            />
          )}
        {status && (
          <div role="status" className="notice">
            {status}
          </div>
        )}
      </main>
      <footer>
        EEZ KEYSTORE / Browser-local recovery · No automatic transactions
      </footer>
    </div>
  );
}
