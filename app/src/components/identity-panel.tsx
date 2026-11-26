import { useId, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useModal } from "connectkit";
import { ArrowLeftRight, ArrowUpRight, Download, Pencil, RotateCcw, Upload, Wallet } from "lucide-react";
import { useAccount, useSignMessage } from "wagmi";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { config } from "../lib/config";
import { errorText } from "../lib/errors";
import type { KeystoreIdentity } from "../lib/keystore";
import { discardSetupWalletKey, importRecovery, localIdentities, parseRecovery, readRecovery, renameIdentity, saveRecovery, saveSetupWalletKey } from "../lib/storage";
import { recoveryMessage, verifyRecoveryIdentity } from "../lib/wallet";
import { registryQueryKey } from "../hooks/registryQuery";
import { Button } from "./button";
import { NicknameEditor } from "./nickname-editor";

export function IdentityPanel({ identity, onIdentityChange, disabled }: {
  identity?: KeystoreIdentity;
  onIdentityChange: (identity: KeystoreIdentity | undefined) => void;
  disabled: boolean;
}) {
  const queryClient = useQueryClient();
  const { address } = useAccount();
  const { signMessageAsync } = useSignMessage();
  const { setOpen: setConnectOpen } = useModal();
  const [status, setStatus] = useState("");
  const [setupError, setSetupError] = useState("");
  const [settingUp, setSettingUp] = useState<"wallet" | "browser">();
  const [importing, setImporting] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const pickerId = useId();
  const changeButton = useRef<HTMLButtonElement>(null);
  const recoveryFile = useRef<HTMLInputElement>(null);
  const busy = disabled || !!settingUp || importing;
  const identities = config.registry && config.rollupChainId ? localIdentities(config.rollupChainId, config.registry) : [];
  const scope = identity && config.registry && config.rollupChainId
    ? { wallet: identity.ethAddress, registry: config.registry, chainId: config.rollupChainId }
    : undefined;
  const nickname = identities.find(data => data.scope.wallet.toLowerCase() === scope?.wallet.toLowerCase())?.identityNickname;

  async function setUpIdentity(source: "wallet" | "browser") {
    if (busy || !config.registry || !config.rollupChainId || (source === "wallet" && !address)) return;
    setSettingUp(source);
    setRenaming(false);
    setChoosing(false);
    setSetupError("");
    setStatus("");
    try {
      const privateKey = source === "browser" ? generatePrivateKey() : undefined;
      const account = privateKey ? privateKeyToAccount(privateKey) : undefined;
      const wallet = account?.address ?? address!;
      const recoveryScope = { wallet, registry: config.registry, chainId: config.rollupChainId };
      const message = recoveryMessage(recoveryScope.chainId, recoveryScope.registry);
      const signature = account ? await account.signMessage({ message }) : await signMessageAsync({ message, account: wallet });
      const data = readRecovery(recoveryScope);
      const recovered = await verifyRecoveryIdentity(wallet, message, signature, data.identity);
      data.identity = privateKey ? { ...recovered, generatedWallet: true } : recovered;
      if (privateKey) saveSetupWalletKey(recoveryScope, privateKey);
      try { saveRecovery(data); }
      catch (error) {
        if (privateKey) discardSetupWalletKey(recoveryScope);
        throw error;
      }
      onIdentityChange(data.identity);
      await queryClient.invalidateQueries({ queryKey: registryQueryKey(recoveryScope) });
      if (identity) setStatus("Identity recovered. Export a recovery file after each keystore change.");
    } catch (error) { (identity ? setStatus : setSetupError)(errorText(error)); }
    finally { setSettingUp(undefined); }
  }

  function selectIdentity(value: KeystoreIdentity | undefined) {
    changeButton.current?.focus();
    onIdentityChange(value);
    setChoosing(false);
    setRenaming(false);
    setStatus("");
    setSetupError("");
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

  async function importData(file: File) {
    if (busy || !config.registry || !config.rollupChainId) return;
    setImporting(true);
    setStatus("");
    try {
      const raw = await file.text();
      const imported = JSON.parse(raw);
      if (imported.scope?.chainId !== config.rollupChainId || imported.scope?.registry?.toLowerCase() !== config.registry.toLowerCase()) throw new Error("Recovery deployment mismatch");
      const data = parseRecovery(raw, imported.scope);
      importRecovery(data);
      const importedIdentity = readRecovery(data.scope).identity;
      if (importedIdentity) selectIdentity(importedIdentity);
      await queryClient.invalidateQueries({ queryKey: registryQueryKey(data.scope) });
      setStatus("Recovery imported.");
    } catch (error) { setStatus(errorText(error)); }
    finally { setImporting(false); }
  }

  return <>
    {!identity && <section className="panel onboarding-panel" aria-labelledby="wallet-setup-title">
      <div className="onboarding-heading">
        <span className="onboarding-icon"><Wallet size={21} aria-hidden="true" /></span>
        <div><span className="onboarding-step">Step 1 of 2</span><h2 id="wallet-setup-title">Choose an identity wallet</h2></div>
      </div>
      <p>Your keystore starts with an Ethereum address. In the next step, choose a signer to manage your keystore and authorize transactions.</p>
      <div className="onboarding-options">
        <div className="onboarding-option">
          <h3>Create a wallet here</h3>
          <p>Generate an Ethereum address in your browser and use a passkey to access your keystore.</p>
          <Button type="button" disabled={busy || !config.registry || !config.rollupChainId} onClick={() => void setUpIdentity("browser")}>
            {settingUp === "browser" ? "Creating wallet…" : "Create wallet in browser"}
          </Button>
        </div>
        <div className="onboarding-option">
          <h3>Use an existing wallet</h3>
          {address ? <code className="mono">{address}</code> : <p>Connect a wallet you already use, then sign a message to open or create your keystore.</p>}
          <Button type="button" variant="outline" disabled={busy || !config.registry || !config.rollupChainId} onClick={() => address ? void setUpIdentity("wallet") : setConnectOpen(true)}>
            {settingUp === "wallet" ? "Waiting for wallet signature…" : address ? "Use connected wallet" : "Connect wallet"}
            {!address && <ArrowUpRight size={15} aria-hidden="true" />}
          </Button>
        </div>
      </div>
      {setupError && <p role="alert" className="notice">{setupError}</p>}
    </section>}
    <section className="panel stack identity-settings" aria-labelledby="identity-settings-title">
      <div className="identity-settings-heading">
        <h2 id="identity-settings-title">Identity &amp; recovery</h2>
        <span className="account-count">{identities.length} saved</span>
      </div>
      {identity && <div className="identity-card">
        <div className="identity-card-header">
          <div className="identity-card-main">
            <span className="onboarding-icon"><Wallet size={20} aria-hidden="true" /></span>
            <div className="identity-card-address">
              <span>Selected identity</span>
              {nickname && <strong>{nickname}</strong>}
              <code className="mono">{identity.ethAddress}</code>
            </div>
          </div>
          <div className="row identity-card-actions">
            <button type="button" className="icon-action" aria-label="Rename identity" title="Rename identity"
              disabled={busy || renaming || !scope} onClick={() => { setStatus(""); setChoosing(false); setRenaming(true); }}>
              <Pencil size={16} aria-hidden="true" />
            </button>
            <Button type="button" size="sm" variant="outline" disabled={!scope || importing} onClick={exportData}>
              <Download size={15} aria-hidden="true" /> Export recovery
            </Button>
          </div>
        </div>
        {scope && renaming && <NicknameEditor key={scope.wallet} label="Identity nickname" nickname={nickname} disabled={busy}
          onCancel={() => setRenaming(false)} onSave={value => { renameIdentity(scope, value); setRenaming(false); }} />}
      </div>}
      <div className="row identity-actions">
        {(identity || identities.length > 0) && <Button type="button" size="sm" variant="outline" ref={changeButton}
          aria-expanded={choosing} aria-controls={pickerId} disabled={busy}
          onClick={() => { setRenaming(false); setChoosing(!choosing); }}>
          <ArrowLeftRight size={15} aria-hidden="true" /> {identity ? "Change identity" : "Choose identity"}
        </Button>}
        {identity && <Button type="button" size="sm" variant="outline" disabled={busy || !address || !scope} onClick={() => void setUpIdentity("wallet")}>
          <RotateCcw size={15} aria-hidden="true" /> {settingUp === "wallet" ? "Recovering…" : "Recover identity"}
        </Button>}
        <Button type="button" size="sm" variant="outline" disabled={busy || !config.registry || !config.rollupChainId} onClick={() => recoveryFile.current?.click()}>
          <Upload size={15} aria-hidden="true" /> {importing ? "Importing…" : "Import recovery"}
        </Button>
        <input ref={recoveryFile} type="file" accept="application/json,.json" hidden onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void importData(file);
        }} />
      </div>
      <div id={pickerId} className="identity-picker" hidden={!choosing}>
        {choosing && <>
          <label>Saved identities<select autoFocus value={identity?.ethAddress.toLowerCase() ?? ""} disabled={busy} onChange={event => {
            const selected = identities.find(data => data.scope.wallet.toLowerCase() === event.target.value);
            if (!selected?.identity) return;
            selectIdentity(selected.identity);
            void queryClient.invalidateQueries({ queryKey: registryQueryKey(selected.scope) });
          }}>
            <option value="" disabled>Select an identity</option>
            {identities.map(data => <option key={data.scope.wallet.toLowerCase()} value={data.scope.wallet.toLowerCase()}>{data.identityNickname ? `${data.identityNickname} · ${data.scope.wallet}` : data.scope.wallet}</option>)}
          </select></label>
          {identity && <button type="button" className="text-link" disabled={busy} onClick={() => selectIdentity(undefined)}>Set up another identity</button>}
        </>}
      </div>
      <p className="identity-recovery-note">Recovery files contain private identity material. Keep them secure and export a fresh backup after changes.</p>
      {status && <div role="status" className="notice">{status}</div>}
    </section>
  </>;
}
