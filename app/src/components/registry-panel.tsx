import { useEffect, useId, useRef, useState } from "react";
import { Download, KeyRound, Pencil, Plus, RefreshCw, ShieldCheck, Trash2, X } from "lucide-react";
import { useAccount } from "wagmi";
import { isAddress, toHex, zeroAddress, zeroHash, type Address, type Hex } from "viem";
import { errorText } from "../lib/errors";
import type { CheckedSigners } from "../hooks/useSignerStatus";
import type { useRegistry } from "../hooks/useRegistry";
import { readRecovery, readSetupWalletKey, savePasskey, type RecoveryData, type RecoveryScope } from "../lib/storage";
import { FIELD, type KeystoreIdentity, type KeystoreLeafRecord, type SignerConfig } from "../lib/keystore";
import { PASSKEY_VK_HASH, credentialForSigner, type PasskeyCredential } from "../lib/passkey";
import { decodeSignerPermission, encodeSignerPermission, permissionTimeInputValue, signerPermissionHash, type PermissionFields } from "../lib/signer-permission";
import { savedStealthAccounts } from "../lib/stealth-accounts";
import { enrollPasskey } from "../lib/webauthn";
import { Button } from "./button";
import { Input } from "./input";
import { StealthAccountPicker } from "./stealth-account-picker";

const leafId = (leaf: KeystoreLeafRecord) => `${leaf.epoch}:${leaf.leafIndex}`;
const signerAddress = (leaf: KeystoreLeafRecord) => toHex(BigInt(leaf.keystore.signer.address), { size: 20 });
const fieldHash = (value: string) => /^0x[\da-f]{64}$/i.test(value) && BigInt(value) < FIELD;
const emptyPermission: PermissionFields = { account: "", startTime: "", endTime: "", callData: "" };
type Role = "owner" | "limited";
const signerRole = (leaf: KeystoreLeafRecord): Role => leaf.keystore.signer.is_owner ? "owner" : "limited";

function PermissionTimeInput({ label, value, help, onChange }: {
  label: string;
  value: string | bigint;
  help: string;
  onChange: (value: string) => void;
}) {
  const id = useId();
  const localValue = permissionTimeInputValue(value);
  return <div className="permission-time">
    <label htmlFor={id}>{label}</label>
    <div className="permission-time-control">
      <Input id={id} type="datetime-local" step={1} value={localValue ?? ""} aria-describedby={`${id}-timezone ${id}-help`} onChange={event => onChange(event.target.value)} />
      <span id={`${id}-timezone`} className="field-help">{Intl.DateTimeFormat().resolvedOptions().timeZone}</span>
    </div>
    <span id={`${id}-help`} className="field-help">{localValue === undefined ? "The saved time is outside the date picker’s range. Choose a date to replace it." : help}</span>
    {localValue === undefined && <Button type="button" variant="outline" size="sm" onClick={() => onChange("")}>Clear saved {label.toLowerCase()}</Button>}
  </div>;
}

export function RegistryPanel({ scope, identity, recovery, registry, signers, checkedSigners, bootstrap }: {
  scope: RecoveryScope;
  identity: KeystoreIdentity;
  recovery: RecoveryData;
  registry: ReturnType<typeof useRegistry>;
  signers: KeystoreLeafRecord[];
  checkedSigners: CheckedSigners | undefined;
  bootstrap: boolean;
}) {
  const { address: connected } = useAccount();
  const [editor, setEditor] = useState<"register" | "change" | "revoke" | null>(null);
  const [selected, setSelected] = useState("");
  const [signer, setSigner] = useState(scope.wallet);
  const [role, setRole] = useState<Role>();
  const [ecdsa, setEcdsa] = useState(false);
  const [vk, setVk] = useState<string>(zeroHash);
  const [auth, setAuth] = useState<"none" | "passkey" | "custom">("none");
  const [firstSigner, setFirstSigner] = useState<"passkey" | "wallet">("passkey");
  const [credentialId, setCredentialId] = useState("");
  const [enrolling, setEnrolling] = useState(false);
  const [passkeyError, setPasskeyError] = useState("");
  const [ownerChoice, setOwnerChoice] = useState("");
  const [permissionFields, setPermissionFields] = useState(emptyPermission);
  const [permissionChainId, setPermissionChainId] = useState(0n);
  const [replacePermission, setReplacePermission] = useState(false);
  const [confirmed, setConfirmed] = useState("");
  const editorRef = useRef<HTMLDivElement>(null);
  const previous = checkedSigners?.active.find(leaf => leafId(leaf) === selected);
  const statusLabel = registry.error ? "Status unavailable" : "Checking status";
  const passkeys = recovery.passkeys;
  const sitePasskeys = passkeys.filter(c => window.location.hostname === c.rpId || window.location.hostname.endsWith(`.${c.rpId}`));
  const credentialKey = (credential: PasskeyCredential) => `${credential.rpId}:${credential.id}`;
  const selectedCredential = sitePasskeys.find(c => credentialKey(c) === credentialId) ?? (bootstrap ? sitePasskeys[0] : undefined);
  const owners = checkedSigners?.active.filter(leaf => leaf.keystore.signer.is_owner && (leaf.keystore.signer.ecdsa_enabled || credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname))) ?? [];
  const ownerChoices = owners.flatMap(leaf => [
    ...(leaf.keystore.signer.ecdsa_enabled ? [{ id: `${leafId(leaf)}:ecdsa`, leaf, passkey: undefined as PasskeyCredential | undefined, label: `Wallet · ${signerAddress(leaf)}` }] : []),
    ...(credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname) ? [{ id: `${leafId(leaf)}:passkey`, leaf, passkey: credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname), label: `Passkey · ${signerAddress(leaf)}` }] : []),
  ]);
  const chosenOwner = ownerChoices.find(c => c.id === ownerChoice) ?? ownerChoices.find(c => !c.passkey && connected && BigInt(c.leaf.keystore.signer.address) === BigInt(connected)) ?? ownerChoices.find(c => c.passkey) ?? ownerChoices[0];
  const ownerLeaf = chosenOwner?.leaf;
  const missingHistory = registry.initialNonceUsed === true && recovery.leaves.length === 0;
  const hasSetupKey = bootstrap && identity.generatedWallet && !!readSetupWalletKey(scope);
  const canAuthorize = bootstrap
    ? hasSetupKey || connected?.toLowerCase() === scope.wallet.toLowerCase()
    : !!chosenOwner && (!!chosenOwner.passkey || !!connected && BigInt(chosenOwner.leaf.keystore.signer.address) === BigInt(connected));
  const busy = registry.change.isPending || registry.resolve.isPending || enrolling;
  const editingBlocked = busy || !registry.data || !!registry.error || (!bootstrap && !checkedSigners) || missingHistory || recovery.pending.length > 0;
  const blocked = editingBlocked || !canAuthorize;
  const owner = bootstrap || role === "owner";
  const passkeyMode = bootstrap ? identity.generatedWallet || firstSigner === "passkey" : auth === "passkey";
  const effectiveSigner = passkeyMode ? selectedCredential?.signerAddress ?? "" : bootstrap ? scope.wallet : signer;
  const legacyPasskeyFallback = passkeyMode && previous?.keystore.signer.ecdsa_enabled &&
    BigInt(previous.keystore.signer.auth_proof_vk_hash) === BigInt(PASSKEY_VK_HASH) &&
    effectiveSigner.toLowerCase() === signerAddress(previous);
  const showFallback = auth === "custom" || legacyPasskeyFallback;
  const effectiveEcdsa = bootstrap ? !passkeyMode : auth === "none" || !!showFallback && ecdsa;
  const effectiveVk = passkeyMode ? PASSKEY_VK_HASH : bootstrap || auth === "none" ? zeroHash : vk;
  const validVk = fieldHash(effectiveVk) && (bootstrap || auth !== "custom" || BigInt(effectiveVk) !== 0n);
  const existingPermission = previous ? BigInt(previous.keystore.signer.permission_hash) : 0n;
  const keepPermission = !bootstrap && !!previous && role === signerRole(previous) && !replacePermission &&
    (owner ? existingPermission !== 0n : !recovery.permissions?.[String(existingPermission)]);
  let encodedPermission: Hex | undefined;
  let permissionError = "";
  if (!bootstrap && role === "limited" && !keepPermission && editor !== "revoke") {
    if (!permissionFields.account) permissionError = "Choose a saved stealth account.";
    else {
      try { encodedPermission = encodeSignerPermission(permissionFields, permissionChainId); }
      catch (error) { permissionError = errorText(error); }
    }
  }
  const permissionHash = keepPermission ? toHex(existingPermission, { size: 32 }) :
    encodedPermission ? toHex(signerPermissionHash(encodedPermission), { size: 32 }) : zeroHash;
  const generatedSigner = identity.generatedWallet && effectiveSigner.toLowerCase() === scope.wallet.toLowerCase();
  const validAddress = isAddress(effectiveSigner) && BigInt(effectiveSigner) !== 0n;
  const removesLastOwner = !!previous && owners.length === 1 && leafId(owners[0]) === leafId(previous);
  const losesOwner = removesLastOwner && (editor === "revoke" || !owner || !(effectiveEcdsa || auth === "passkey" && selectedCredential) || BigInt(previous.keystore.signer.address) !== BigInt(isAddress(effectiveSigner) ? effectiveSigner : zeroAddress));
  const valid = !generatedSigner && validAddress && validVk && (owner || role === "limited" && (keepPermission || !!encodedPermission));
  const error = registry.error ?? registry.change.error ?? registry.resolve.error;

  useEffect(() => {
    if (editor) {
      editorRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      editorRef.current?.focus({ preventScroll: true });
    }
  }, [editor, selected]);

  function openEditor(action: "register" | "change" | "revoke", leaf?: KeystoreLeafRecord) {
    registry.change.reset();
    setConfirmed("");
    setOwnerChoice("");
    setSelected(leaf ? leafId(leaf) : "");
    setSigner(leaf ? signerAddress(leaf) : "");
    setRole(leaf && signerRole(leaf));
    setEcdsa(leaf?.keystore.signer.ecdsa_enabled ?? false);
    const hash = leaf ? toHex(BigInt(leaf.keystore.signer.auth_proof_vk_hash), { size: 32 }) : zeroHash;
    setVk(hash);
    setAuth(hash === zeroHash ? "none" : hash === PASSKEY_VK_HASH ? "passkey" : "custom");
    const credential = leaf ? credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname) : undefined;
    setCredentialId(credential ? credentialKey(credential) : "");
    setPasskeyError("");
    const saved = leaf && recovery.permissions?.[String(BigInt(leaf.keystore.signer.permission_hash))];
    const decoded = saved && decodeSignerPermission(saved);
    setPermissionFields(decoded ? { account: decoded.account, startTime: decoded.startTime, endTime: decoded.endTime, callData: decoded.callData } : emptyPermission);
    setPermissionChainId(decoded ? decoded.chainId : 0n);
    setReplacePermission(false);
    setEditor(action);
  }
  function submit() {
    const action = bootstrap ? "register" : editor;
    if (blocked || !action || (action !== "revoke" && !valid) || (action !== "register" && !previous)) return;
    registry.change.mutate({
      identity,
      owner: bootstrap ? undefined : ownerLeaf,
      passkey: bootstrap ? undefined : chosenOwner?.passkey,
      previous: bootstrap ? undefined : previous,
      permission: action === "revoke" ? undefined : encodedPermission,
      signer: action === "revoke"
        ? { address: zeroAddress, isOwner: false, ecdsaEnabled: false, authProofVkHash: zeroHash, permissionHash: zeroHash }
        : { address: effectiveSigner as Address, isOwner: owner, ecdsaEnabled: effectiveEcdsa, authProofVkHash: effectiveVk as Hex, permissionHash } satisfies SignerConfig,
    }, { onSuccess: () => {
      setEditor(null);
      setSelected("");
      setConfirmed(action === "revoke" ? "Signer revoked." : action === "change" ? "Signer updated. The list is up to date." : "Signer registered and added to your keystore.");
    } });
  }
  async function createPasskey() {
    setEnrolling(true); setPasskeyError("");
    try {
      const credential = await enrollPasskey(`Keystore ${scope.wallet.slice(0, 10)}`, passkeys);
      savePasskey(scope, credential);
      setCredentialId(credentialKey(credential));
    } catch (error) { setPasskeyError(errorText(error)); }
    finally { setEnrolling(false); }
  }

  function exportSetupKey() {
    if (!hasSetupKey || editingBlocked || readRecovery(scope).leaves.length) return;
    const privateKey = readSetupWalletKey(scope);
    if (!privateKey) return;
    const url = URL.createObjectURL(new Blob([privateKey], { type: "text/plain" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `wallet-${scope.wallet}.txt`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  const passkeyPicker = <div className="passkey-picker">
    {(!bootstrap || sitePasskeys.length > 0) && <label>Saved passkey<select value={selectedCredential ? credentialKey(selectedCredential) : ""} disabled={busy} onChange={event => setCredentialId(event.target.value)}>
      {!bootstrap && <option value="">Create or choose a passkey</option>}
      {sitePasskeys.map(c => <option key={credentialKey(c)} value={credentialKey(c)}>{c.signerAddress} · {c.rpId}</option>)}
    </select></label>}
    <Button variant="outline" disabled={busy || (bootstrap && editingBlocked)} onClick={() => void createPasskey()}>{enrolling ? "Creating passkey…" : sitePasskeys.length && bootstrap ? "Create another passkey" : "Create passkey"}</Button>
    {!bootstrap && <p className="field-help">Your device keeps the private key. Created passkeys remain saved for retry if registration is cancelled. Export recovery after registering.</p>}
    {!bootstrap && selectedCredential && <details><summary>Public key</summary><code className="permission-hash">{selectedCredential.publicKey}</code></details>}
  </div>;

  const feedback = <>
    {registry.change.isPending && <div className="notice signer-notice" role="status" aria-live="polite"><strong>{registry.phase}</strong><p>{Math.floor(registry.elapsed / 60)}m {registry.elapsed % 60}s elapsed.</p>{registry.submittedHash ? <p className="mono">Transaction submitted: {registry.submittedHash}</p> : <p>Browser proof generation can take several minutes. Keep this tab open.</p>}</div>}
    {(recovery.pending.length > 0 || recovery.drafts.length > 0) && <div className="notice signer-notice"><p>Submitted signer transactions are checked automatically. If a transaction was interrupted, recheck its receipt to restore the confirmed signer.</p><Button variant="outline" disabled={busy} onClick={() => registry.resolve.mutate()}>Check pending receipts</Button></div>}
    {error && <div role="alert" className="notice signer-notice">{errorText(error)}</div>}
    {passkeyError && <div role="alert" className="notice signer-notice">{passkeyError}</div>}
    {confirmed && <div role="status" className="transaction-status signer-notice">{confirmed}<span className="backup-reminder">Export an updated recovery file below.</span></div>}
  </>;

  if (bootstrap) return <section className="panel onboarding-panel" aria-labelledby="first-signer-title">
    <div className="onboarding-heading">
      <span className="onboarding-icon"><KeyRound size={21} aria-hidden="true" /></span>
      <div><span className="onboarding-step">Step 2 of 2</span><h2 id="first-signer-title">Register your first signer</h2></div>
    </div>
    <p>Your first signer becomes an owner. You’ll use it to manage signers and authorize transactions.</p>
    <div className="setup-identity">
      <div><span>{identity.generatedWallet ? "Browser-created identity wallet" : "Identity wallet"}</span><code className="mono">{scope.wallet}</code></div>
      {hasSetupKey && !editingBlocked && !recovery.leaves.length && <Button variant="outline" size="sm" onClick={exportSetupKey}><Download size={15} aria-hidden="true" /> Export private key</Button>}
    </div>
    {identity.generatedWallet
      ? <p className="setup-help">Choose a passkey to access your keystore. This wallet authorizes setup once. The app removes its private key after registration. Keep any exported copy private.</p>
      : <fieldset className="onboarding-choice" disabled={editingBlocked}>
        <legend>Signer type</legend>
        <label><input type="radio" name="first-signer" checked={firstSigner === "passkey"} onChange={() => setFirstSigner("passkey")} /> Passkey <span>Recommended</span></label>
        <label><input type="radio" name="first-signer" checked={firstSigner === "wallet"} onChange={() => setFirstSigner("wallet")} /> Identity wallet</label>
      </fieldset>}
    {passkeyMode && passkeyPicker}
    {!canAuthorize && <p role="status" className="notice">{identity.generatedWallet
      ? "The setup key is unavailable in this tab. Connect your wallet using an exported key, or choose a different identity below."
      : `Connect ${scope.wallet} to approve registration.`}</p>}
    <div className="row setup-submit"><Button disabled={blocked || !valid} onClick={submit}>{registry.change.isPending ? "Registering…" : "Register first signer"}</Button>
      {!identity.generatedWallet && passkeyMode && <span>Your identity wallet approves this registration. Use your passkey for access afterward.</span>}</div>
    {feedback}
  </section>;

  return <section className="panel signers-panel" aria-labelledby="signers-title">
    <div className="signers-heading">
      <div><div className="eyebrow">Keystore access</div>
        <div className="signers-title"><h2 id="signers-title">Signers</h2><span className="signers-status" role="status">{!checkedSigners && statusLabel}</span></div>
        <p>Control who can authorize your accounts.</p>
      </div>
      <div className="row">
        <Button variant="outline" size="sm" aria-label="Refresh signers" disabled={busy || registry.isFetching} onClick={() => registry.refetch()}><RefreshCw size={15} aria-hidden="true" /></Button>
        <Button disabled={editingBlocked || !!editor} onClick={() => openEditor("register")}><Plus size={16} aria-hidden="true" /> Register new signer</Button>
      </div>
    </div>
    {missingHistory && <div role="alert" className="notice signer-notice">This keystore is already registered. Import its recovery history below to restore the signer list.</div>}
    {[...new Set(checkedSigners?.unverified.map(({ reason }) => reason))].map(reason => <div role="alert" className="notice signer-notice" key={reason}>{reason}</div>)}
    <div className="signer-table-scroll">
      <table className="signer-table" aria-label="Keystore signers" aria-busy={!checkedSigners && !registry.error}>
        <thead><tr><th scope="col">Signer address</th><th scope="col">Permissions</th><th scope="col">Role</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          {signers.map(leaf => <tr key={leafId(leaf)}>
            <td><code className="signer-address">{signerAddress(leaf)}</code><div className="signer-detail">{BigInt(leaf.keystore.signer.auth_proof_vk_hash) === BigInt(PASSKEY_VK_HASH) ? "Passkey" : BigInt(leaf.keystore.signer.auth_proof_vk_hash) !== 0n ? "Custom proof" : "Ethereum wallet"}{BigInt(leaf.keystore.signer.auth_proof_vk_hash) !== 0n && leaf.keystore.signer.ecdsa_enabled ? " · Wallet fallback" : ""}{connected && BigInt(connected) === BigInt(leaf.keystore.signer.address) ? " · Connected wallet" : ""}</div>
            </td>
            <td><span className="permission-label">{leaf.keystore.signer.is_owner ? "Full access" : BigInt(leaf.keystore.signer.permission_hash) === 0n ? "No execution permission" : "Account limits"}</span>
              {BigInt(leaf.keystore.signer.permission_hash) !== 0n && <code className="permission-hash" title="Registered permission hash">{toHex(BigInt(leaf.keystore.signer.permission_hash), { size: 32 })}</code>}
            </td>
            <td><span className={`role-badge${leaf.keystore.signer.is_owner ? " owner" : ""}`}>{leaf.keystore.signer.is_owner && <ShieldCheck size={12} aria-hidden="true" />}{leaf.keystore.signer.is_owner ? "Owner" : "Limited access"}</span></td>
            <td><div className="signer-actions"><Button variant="outline" size="sm" disabled={editingBlocked} onClick={() => openEditor("change", leaf)} aria-label={`Change signer ${signerAddress(leaf)}`}><Pencil size={13} aria-hidden="true" /> Change</Button>
              <Button variant="outline" size="sm" className="danger-action" disabled={editingBlocked} onClick={() => openEditor("revoke", leaf)} aria-label={`Revoke signer ${signerAddress(leaf)}`}><Trash2 size={13} aria-hidden="true" /> Revoke</Button></div></td>
          </tr>)}
          {!signers.length && <tr><td colSpan={4} className="signers-empty">{registry.error ? "Could not load signers. Try refreshing." : missingHistory ? "Restore your recovery file to see your signers." : !checkedSigners ? "No saved signers to show." : "No active signers. Register a signer to authorize your accounts."}</td></tr>}
        </tbody>
      </table>
    </div>
    {editor && <div className="signer-editor stack" ref={editorRef} tabIndex={-1} role="region" aria-label={editor === "revoke" ? "Revoke signer" : editor === "change" ? "Change signer" : "Register new signer"}>
      <div className="editor-heading"><h3>{editor === "revoke" ? "Revoke signer" : editor === "change" ? "Change signer" : "Register new signer"}</h3><button type="button" className="copy-address" aria-label="Close signer form" disabled={busy} onClick={() => setEditor(null)}><X size={18} /></button></div>
      {editor === "revoke" ? <p>Revoke access for <code className="mono">{signer}</code>? This signer will no longer be able to authorize your accounts.</p> : <>
        <label>Signing method<select value={auth} disabled={busy} onChange={event => setAuth(event.target.value as typeof auth)}><option value="none">Ethereum wallet (ECDSA)</option><option value="passkey">Passkey</option><option value="custom">Custom authorization proof</option></select></label>
        {passkeyMode && passkeyPicker}
        <label>Signer address<Input value={effectiveSigner} disabled={busy || passkeyMode} placeholder="0x…" spellCheck={false} onChange={event => setSigner(event.target.value)} />
          <span className="field-help">{passkeyMode ? "Derived from the passkey public key." : auth === "none" ? "Use the address of the Ethereum wallet that will sign." : "Use the signer address that your proof verifies."}</span></label>
        {effectiveSigner && (!validAddress || generatedSigner) && <p role="alert" className="field-help">{generatedSigner ? "The browser-created wallet is reserved for account setup. Choose a different signer." : "Enter a valid, nonzero signer address."}</p>}
        {auth === "custom" && <label>Verification key hash<Input value={vk} disabled={busy} spellCheck={false} onChange={event => setVk(event.target.value)} /><span className="field-help">Use the nonzero 32-byte field hash for your proof’s verification key.</span>{vk !== zeroHash && !validVk && <span role="alert" className="field-help">Enter a valid verification key hash.</span>}</label>}
        {showFallback && <div className="signer-fallback">
          <label><input type="checkbox" aria-describedby="signer-fallback-help" checked={ecdsa} disabled={busy} onChange={event => setEcdsa(event.target.checked)} /> Allow Ethereum wallet fallback (ECDSA)</label>
          <p id="signer-fallback-help" className="field-help">A wallet that controls this same signer address can approve with an Ethereum signature. The same access limits apply.</p>
        </div>}
        <fieldset className="signer-access" disabled={busy}>
          <legend>Access level</legend>
          <label><input type="radio" name="signer-role" checked={role === "owner"} onChange={() => setRole("owner")} /><span><strong>Owner (full access)</strong><span className="field-help">Manage signers and authorize any transaction for this keystore.</span></span></label>
          <label><input type="radio" name="signer-role" checked={role === "limited"} onChange={() => setRole("limited")} /><span><strong>Limited access</strong><span className="field-help">Authorize transactions for one stealth account within the limits below.</span></span></label>
        </fieldset>
        {keepPermission && <div className="notice signer-legacy-permission">
          <p>{owner ? "This owner has a legacy permission attached." : existingPermission === 0n ? "This signer has no execution permission. Set account limits to enable transactions." : "Only the hash of this permission is available. To change its limits, enter the replacement permission."}</p>
          <Button variant="outline" size="sm" disabled={busy} onClick={() => setReplacePermission(true)}>{owner ? "Clear legacy permission" : "Set permission limits"}</Button>
        </div>}
        {role === "limited" && !keepPermission && <fieldset className="signer-permission" disabled={busy}>
          <legend>Permission limits</legend>
          <StealthAccountPicker key={`${editor}:${selected}`} accounts={savedStealthAccounts(recovery.accounts, identity.accountAddress)}
            value={permissionFields.account} disabled={busy} onChange={account => setPermissionFields({ ...permissionFields, account })} />
          <div className="permission-times">
            <PermissionTimeInput label="Start time" value={permissionFields.startTime} help="Leave blank for immediate access." onChange={startTime => setPermissionFields({ ...permissionFields, startTime })} />
            <PermissionTimeInput label="End time" value={permissionFields.endTime} help="Leave blank for no expiry." onChange={endTime => setPermissionFields({ ...permissionFields, endTime })} />
          </div>
          <label>Call data<textarea rows={3} value={permissionFields.callData} placeholder="0x" spellCheck={false} onChange={event => setPermissionFields({ ...permissionFields, callData: event.target.value })} />
            <span className="field-help">Use 0x to allow any call. A four-byte selector allows every call to that method. Full account calldata matches the exact operation, including its execute or executeBatch wrapper.</span></label>
          {permissionError && Object.values(permissionFields).some(Boolean) && <p role="alert" className="field-help">{permissionError}</p>}
        </fieldset>}
      </>}
      {losesOwner && <div role="alert" className="notice">This changes the last available owner. Keep a working owner to retain access; a recovery backup cannot restore revoked access.</div>}
      {editor !== "register" && checkedSigners && !previous && <div role="alert" className="notice">This signer is no longer active. Close the form and refresh the list.</div>}
      {!!ownerChoices.length && <label>Authorize with<select aria-label="Owner authorization" value={chosenOwner?.id ?? ""} disabled={busy} onChange={event => setOwnerChoice(event.target.value)}>{ownerChoices.map(choice => <option key={choice.id} value={choice.id}>{choice.label}</option>)}</select><span className="field-help">Choose an existing owner to approve this transaction.</span></label>}
      {!canAuthorize && checkedSigners && !missingHistory && <div role="alert" className="notice">{chosenOwner ? `Connect ${signerAddress(chosenOwner.leaf)} to authorize this transaction.` : "Connect an active owner wallet or import recovery metadata to use an existing owner passkey."}</div>}
      <div className="row"><Button className={editor === "revoke" ? "danger-button" : undefined} disabled={blocked || (editor !== "revoke" && !valid) || (editor !== "register" && !previous)} onClick={submit}>{busy ? "Working…" : editor === "revoke" ? "Confirm revoke" : editor === "change" ? "Save changes" : "Register signer"}</Button><Button variant="outline" disabled={busy} onClick={() => setEditor(null)}>Cancel</Button></div>
    </div>}
    {feedback}
  </section>;
}
