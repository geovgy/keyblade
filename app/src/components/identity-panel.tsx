import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useAccount, useSignMessage } from "wagmi";
import { config } from "../lib/config";
import { errorText } from "../lib/errors";
import type { KeystoreIdentity } from "../lib/keystore";
import { importRecovery, localIdentities, parseRecovery, readRecovery, saveRecovery } from "../lib/storage";
import { recoveryMessage, verifyRecoveryIdentity } from "../lib/wallet";
import { registryQueryKey } from "../hooks/useRegistry";
import { Button } from "./button";

export function IdentityPanel({ identity, onIdentityChange, disabled }: {
  identity?: KeystoreIdentity;
  onIdentityChange: (identity: KeystoreIdentity | undefined) => void;
  disabled: boolean;
}) {
  const queryClient = useQueryClient();
  const { address } = useAccount();
  const { signMessageAsync } = useSignMessage();
  const [status, setStatus] = useState("");
  const [recovering, setRecovering] = useState(false);
  const identities = config.registry && config.rollupChainId ? localIdentities(config.rollupChainId, config.registry) : [];
  const scope = identity && config.registry && config.rollupChainId
    ? { wallet: identity.ethAddress, registry: config.registry, chainId: config.rollupChainId }
    : undefined;

  async function unlock() {
    if (!config.registry || !config.rollupChainId || !address) return;
    setRecovering(true);
    setStatus("");
    const recoveryScope = { wallet: address, registry: config.registry, chainId: config.rollupChainId };
    try {
      const message = recoveryMessage(recoveryScope.chainId, recoveryScope.registry);
      const signature = await signMessageAsync({ message, account: address });
      const data = readRecovery(recoveryScope);
      const recovered = await verifyRecoveryIdentity(address, message, signature, data.identity);
      data.identity = recovered;
      saveRecovery(data);
      onIdentityChange(recovered);
      await queryClient.invalidateQueries({ queryKey: registryQueryKey(recoveryScope) });
      setStatus("Identity recovered. Export a recovery file after each keystore change.");
    } catch (error) { setStatus(errorText(error)); }
    finally { setRecovering(false); }
  }
  function exportData() {
    if (!scope) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(readRecovery(scope), null, 2)], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "keystore-recovery.json";
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return <details className="panel utility-panel identity-settings" open={!identity}>
    <summary>Identity &amp; recovery <span>{identity ? "Manage backup and switch identity" : "Set up your keystore"}</span></summary>
    <div className="stack utility-content">
      <p>Recover your identity with your wallet signature. Recovery files contain private identity material and your configuration history. Keep them secure and export a new backup after changes.</p>
      <div className="identity-controls">
        <label>Local identity<select value={identity?.ethAddress.toLowerCase() ?? ""} disabled={disabled || recovering} onChange={event => {
          onIdentityChange(identities.find(data => data.scope.wallet.toLowerCase() === event.target.value)?.identity);
          setStatus("");
        }}>
          <option value="">Select identity</option>
          {identities.map(data => <option key={data.scope.wallet.toLowerCase()} value={data.scope.wallet.toLowerCase()}>{data.scope.wallet}</option>)}
        </select></label>
        <Button disabled={disabled || recovering || !address || !config.registry || !config.rollupChainId} onClick={unlock}>{recovering ? "Recovering…" : "Recover identity"}</Button>
      </div>
      <div className="row recovery-actions">
        <Button variant="outline" disabled={!scope} onClick={exportData}>Export recovery</Button>
        <label>Import recovery<input type="file" accept="application/json" disabled={disabled || recovering || !config.registry || !config.rollupChainId} onChange={async event => {
          const file = event.target.files?.[0];
          if (!file || !config.registry || !config.rollupChainId) return;
          try {
            const raw = await file.text();
            const imported = JSON.parse(raw);
            if (imported.scope?.chainId !== config.rollupChainId || imported.scope?.registry?.toLowerCase() !== config.registry.toLowerCase()) throw new Error("Recovery deployment mismatch");
            const data = parseRecovery(raw, imported.scope);
            importRecovery(data);
            onIdentityChange(readRecovery(data.scope).identity);
            await queryClient.invalidateQueries({ queryKey: registryQueryKey(data.scope) });
            setStatus("Recovery imported.");
          } catch (error) { setStatus(errorText(error)); }
          event.target.value = "";
        }} /></label>
      </div>
      {status && <div role="status" className="notice">{status}</div>}
    </div>
  </details>;
}
