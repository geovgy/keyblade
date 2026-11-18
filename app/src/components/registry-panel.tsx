import { useEffect, useRef, useState } from "react";
import { Pencil, Plus, RefreshCw, ShieldCheck, Trash2, X } from "lucide-react";
import { useAccount } from "wagmi";
import { isAddress, toHex, zeroAddress, zeroHash, type Address, type Hex } from "viem";
import { errorText } from "../lib/errors";
import { inspectWitnesses } from "../hooks/witnesses";
import type { useRegistry } from "../hooks/useRegistry";
import { readRecovery, savePasskey, type RecoveryScope } from "../lib/storage";
import { FIELD, type KeystoreIdentity, type KeystoreLeafRecord, type SignerConfig } from "../lib/keystore";
import { PASSKEY_VK_HASH, credentialForSigner, mergePasskeys, type PasskeyCredential } from "../lib/passkey";
import { enrollPasskey } from "../lib/webauthn";
import { Button } from "./button";
import { Input } from "./input";

const leafId = (leaf: KeystoreLeafRecord) => `${leaf.epoch}:${leaf.leafIndex}`;
const signerAddress = (leaf: KeystoreLeafRecord) => toHex(BigInt(leaf.keystore.signer.address), { size: 20 });
const fieldHash = (value: string) => /^0x[\da-f]{64}$/i.test(value) && BigInt(value) < FIELD;

export function RegistryPanel({ scope, identity, registry }: {
  scope: RecoveryScope;
  identity: KeystoreIdentity;
  registry: ReturnType<typeof useRegistry>;
}) {
  const { address: connected } = useAccount();
  const [editor, setEditor] = useState<"register" | "change" | "revoke" | null>(null);
  const [selected, setSelected] = useState("");
  const [signer, setSigner] = useState(scope.wallet);
  const [owner, setOwner] = useState(false);
  const [ecdsa, setEcdsa] = useState(true);
  const [vk, setVk] = useState<string>(zeroHash);
  const [auth, setAuth] = useState<"none" | "passkey" | "custom">("none");
  const [credentialId, setCredentialId] = useState("");
  const [created, setCreated] = useState<PasskeyCredential>();
  const [enrolling, setEnrolling] = useState(false);
  const [passkeyError, setPasskeyError] = useState("");
  const [ownerChoice, setOwnerChoice] = useState("");
  const [permission, setPermission] = useState<string>(zeroHash);
  const [confirmed, setConfirmed] = useState("");
  const editorRef = useRef<HTMLDivElement>(null);
  const recovery = registry.data?.recovery ?? readRecovery(scope);
  const witnesses = inspectWitnesses(registry.data?.snapshot, recovery.leaves, identity.nullifyingSecret);
  // Revocation writes a zero-address replacement. It is history, not a signer.
  const signers = witnesses.usable.filter(leaf => BigInt(leaf.keystore.signer.address) !== 0n);
  const previous = signers.find(leaf => leafId(leaf) === selected);
  const passkeys = mergePasskeys(readRecovery(scope).passkeys, created ? [created] : []);
  const credentialKey = (credential: PasskeyCredential) => `${credential.rpId}:${credential.id}`;
  const selectedCredential = passkeys.find(c => credentialKey(c) === credentialId);
  const owners = signers.filter(leaf => leaf.keystore.signer.is_owner && (leaf.keystore.signer.ecdsa_enabled || credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname)));
  const ownerChoices = owners.flatMap(leaf => [
    ...(leaf.keystore.signer.ecdsa_enabled ? [{ id: `${leafId(leaf)}:ecdsa`, leaf, passkey: undefined as PasskeyCredential | undefined, label: `Wallet · ${signerAddress(leaf)}` }] : []),
    ...(credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname) ? [{ id: `${leafId(leaf)}:passkey`, leaf, passkey: credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname), label: `Passkey · ${signerAddress(leaf)}` }] : []),
  ]);
  const chosenOwner = ownerChoices.find(c => c.id === ownerChoice) ?? ownerChoices.find(c => !c.passkey && connected && BigInt(c.leaf.keystore.signer.address) === BigInt(connected)) ?? ownerChoices.find(c => c.passkey) ?? ownerChoices[0];
  const ownerLeaf = chosenOwner?.leaf;
  const bootstrap = registry.data?.initialNonceUsed === false;
  const missingHistory = registry.data?.initialNonceUsed === true && recovery.leaves.length === 0;
  const canAuthorize = bootstrap
    ? connected?.toLowerCase() === scope.wallet.toLowerCase()
    : !!chosenOwner && (!!chosenOwner.passkey || !!connected && BigInt(chosenOwner.leaf.keystore.signer.address) === BigInt(connected));
  const busy = registry.change.isPending || registry.resolve.isPending || enrolling;
  const editingBlocked = busy || !registry.data || missingHistory || recovery.pending.length > 0;
  const blocked = editingBlocked || !canAuthorize;
  const passkeyAddress = selectedCredential?.signerAddress ?? "";
  const effectiveSigner = bootstrap ? scope.wallet : auth === "passkey" ? passkeyAddress : signer;
  const effectiveEcdsa = auth === "passkey" ? false : ecdsa;
  const effectiveVk = auth === "passkey" ? PASSKEY_VK_HASH : auth === "none" ? zeroHash : vk;
  const removesLastOwner = !!previous && owners.length === 1 && leafId(owners[0]) === leafId(previous);
  const losesOwner = removesLastOwner && (editor === "revoke" || !owner || !(effectiveEcdsa || auth === "passkey" && selectedCredential) || BigInt(previous.keystore.signer.address) !== BigInt(isAddress(effectiveSigner) ? effectiveSigner : zeroAddress));
  const valid = isAddress(effectiveSigner) && BigInt(effectiveSigner) !== 0n && fieldHash(effectiveVk) && fieldHash(permission) && (auth !== "none" || effectiveEcdsa) && (!bootstrap || (owner && effectiveEcdsa && auth === "none"));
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
    setSigner(leaf ? signerAddress(leaf) : bootstrap ? scope.wallet : "");
    setOwner(leaf?.keystore.signer.is_owner ?? bootstrap);
    setEcdsa(leaf?.keystore.signer.ecdsa_enabled ?? true);
    const hash = leaf ? toHex(BigInt(leaf.keystore.signer.auth_proof_vk_hash), { size: 32 }) : zeroHash;
    setVk(hash);
    setAuth(hash === zeroHash ? "none" : hash === PASSKEY_VK_HASH ? "passkey" : "custom");
    const credential = leaf ? credentialForSigner(passkeys, leaf.keystore.signer, window.location.hostname) : undefined;
    setCredentialId(credential ? credentialKey(credential) : "");
    setPasskeyError("");
    setPermission(leaf ? toHex(BigInt(leaf.keystore.signer.permission_hash), { size: 32 }) : zeroHash);
    setEditor(action);
  }
  function submit() {
    if (blocked || !editor || (editor !== "revoke" && !valid) || (editor !== "register" && !previous)) return;
    const action = editor;
    if (auth === "passkey" && selectedCredential && action !== "revoke") {
      try { savePasskey(scope, selectedCredential); }
      catch (error) { setPasskeyError(errorText(error)); return; }
    }
    registry.change.mutate({
      identity,
      owner: ownerLeaf,
      passkey: bootstrap ? undefined : chosenOwner?.passkey,
      previous,
      signer: action === "revoke"
        ? { address: zeroAddress, isOwner: false, ecdsaEnabled: false, authProofVkHash: zeroHash, permissionHash: zeroHash }
        : { address: effectiveSigner as Address, isOwner: owner, ecdsaEnabled: effectiveEcdsa, authProofVkHash: effectiveVk as Hex, permissionHash: permission as Hex } satisfies SignerConfig,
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
      setCreated(credential); setCredentialId(credentialKey(credential));
      savePasskey(scope, credential);
    } catch (error) { setPasskeyError(errorText(error)); }
    finally { setEnrolling(false); }
  }

  return <section className="panel signers-panel" aria-labelledby="signers-title">
    <div className="signers-heading">
      <div><div className="eyebrow">Keystore access</div><h2 id="signers-title">Signers</h2><p>Control who can authorize your accounts.</p></div>
      <div className="row">
        <Button variant="outline" size="sm" aria-label="Refresh signers" disabled={busy || registry.isFetching} onClick={() => registry.refetch()}><RefreshCw size={15} aria-hidden="true" /></Button>
        <Button disabled={busy || !registry.data || !!editor || recovery.pending.length > 0} onClick={() => openEditor("register")}><Plus size={16} aria-hidden="true" /> Register new signer</Button>
      </div>
    </div>
    {bootstrap && <div className="notice signer-notice">Register your first signer to get started. Its address is your identity wallet; keep Owner and ECDSA enabled to manage your keystore.</div>}
    {missingHistory && <div role="alert" className="notice signer-notice">This keystore is already registered. Import its recovery history below to restore the signer list.</div>}
    {witnesses.unsupportedReasons.map(reason => <div role="alert" className="notice signer-notice" key={reason}>{reason}</div>)}
    <div className="signer-table-scroll">
      <table className="signer-table" aria-label="Keystore signers" aria-busy={registry.isFetching}>
        <thead><tr><th scope="col">Signer address</th><th scope="col">Permissions</th><th scope="col">Role</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          {signers.map(leaf => <tr key={leafId(leaf)}>
            <td><code className="signer-address">{signerAddress(leaf)}</code><div className="signer-detail">{BigInt(leaf.keystore.signer.auth_proof_vk_hash) === BigInt(PASSKEY_VK_HASH) ? "Passkey" : leaf.keystore.signer.ecdsa_enabled ? "ECDSA" : "Custom proof"}{connected && BigInt(connected) === BigInt(leaf.keystore.signer.address) ? " · Connected wallet" : ""}</div></td>
            <td><span className="permission-label">{leaf.keystore.signer.is_owner ? "Full access" : BigInt(leaf.keystore.signer.permission_hash) === 0n ? "No execution permission" : "Custom permission"}</span>
              {BigInt(leaf.keystore.signer.permission_hash) !== 0n && <code className="permission-hash" title="Registered permission hash">{toHex(BigInt(leaf.keystore.signer.permission_hash), { size: 32 })}</code>}
            </td>
            <td><span className={`role-badge${leaf.keystore.signer.is_owner ? " owner" : ""}`}>{leaf.keystore.signer.is_owner && <ShieldCheck size={12} aria-hidden="true" />}{leaf.keystore.signer.is_owner ? "Owner" : "Signer"}</span></td>
            <td><div className="signer-actions"><Button variant="outline" size="sm" disabled={editingBlocked} onClick={() => openEditor("change", leaf)} aria-label={`Change signer ${signerAddress(leaf)}`}><Pencil size={13} aria-hidden="true" /> Change</Button>
              <Button variant="outline" size="sm" className="danger-action" disabled={editingBlocked} onClick={() => openEditor("revoke", leaf)} aria-label={`Revoke signer ${signerAddress(leaf)}`}><Trash2 size={13} aria-hidden="true" /> Revoke</Button></div></td>
          </tr>)}
          {!signers.length && <tr><td colSpan={4} className="signers-empty">{registry.isPending ? "Loading signers…" : registry.error ? "Could not load signers. Try refreshing." : missingHistory ? "Restore your recovery file to see your signers." : "No active signers. Register a signer to authorize your accounts."}</td></tr>}
        </tbody>
      </table>
    </div>
    {editor && <div className="signer-editor stack" ref={editorRef} tabIndex={-1} role="region" aria-label={editor === "revoke" ? "Revoke signer" : editor === "change" ? "Change signer" : "Register new signer"}>
      <div className="editor-heading"><h3>{editor === "revoke" ? "Revoke signer" : editor === "change" ? "Change signer" : "Register new signer"}</h3><button type="button" className="copy-address" aria-label="Close signer form" disabled={busy} onClick={() => setEditor(null)}><X size={18} /></button></div>
      {editor === "revoke" ? <p>Revoke access for <code className="mono">{signer}</code>? This signer will no longer be able to authorize your accounts.</p> : <>
        <label>Authorization proof<select value={auth} disabled={busy || bootstrap} onChange={event => setAuth(event.target.value as typeof auth)}><option value="none">None (ECDSA wallet)</option><option value="passkey">Passkey (P-256 / WebAuthn)</option><option value="custom">Custom verification key</option></select></label>
        {auth === "passkey" && <div className="stack"><label>Saved passkey<select aria-label="Saved passkey" value={credentialId} disabled={busy} onChange={event => setCredentialId(event.target.value)}><option value="">Create or choose a passkey</option>{passkeys.filter(c => window.location.hostname === c.rpId || window.location.hostname.endsWith(`.${c.rpId}`)).map(c => <option key={credentialKey(c)} value={credentialKey(c)}>{c.signerAddress} · {c.rpId}</option>)}</select></label><Button variant="outline" disabled={busy} onClick={() => void createPasskey()}>{enrolling ? "Creating passkey…" : "Create passkey"}</Button><p className="field-help">Your device keeps the private key. Created passkeys remain saved for retry if registration is cancelled. Export recovery after registering.</p>{selectedCredential && <details><summary>Public key</summary><code className="permission-hash">{selectedCredential.publicKey}</code></details>}</div>}
        <label>Signer address<Input value={effectiveSigner} disabled={busy || bootstrap || auth === "passkey"} placeholder="0x…" spellCheck={false} onChange={event => setSigner(event.target.value)} />{auth === "passkey" && <span className="field-help">Derived from the passkey public key.</span>}</label>
        <div className="row signer-flags"><label><input type="checkbox" checked={owner} disabled={busy || bootstrap} onChange={event => setOwner(event.target.checked)} /> Owner</label><label><input type="checkbox" checked={effectiveEcdsa} disabled={busy || bootstrap || auth === "passkey"} onChange={event => setEcdsa(event.target.checked)} /> ECDSA</label></div>
        <p className="field-help">Owners can manage signers and authorize transactions. Other signers need a custom permission.</p>
        <div className="signer-hash-fields"><label>Permission hash<Input value={permission} disabled={busy} spellCheck={false} onChange={event => setPermission(event.target.value)} /><span className="field-help">Use a zero hash for an unrestricted owner.</span></label>
          <label>Verification key hash<Input value={effectiveVk} disabled={busy || auth !== "custom"} spellCheck={false} onChange={event => setVk(event.target.value)} /><span className="field-help">{auth === "passkey" ? "Set automatically for the bundled passkey circuit." : "Use a zero hash for ECDSA signing."}</span></label></div>
        {!valid && effectiveSigner && <p role="alert" className="field-help">Enter a nonzero signer address and 32-byte field hashes. Enable ECDSA or select an authorization proof.</p>}
      </>}
      {losesOwner && <div role="alert" className="notice">This changes the last available owner. Keep a working owner to retain access; a recovery backup cannot restore revoked access.</div>}
      {editor !== "register" && !previous && <div role="alert" className="notice">This signer is no longer active. Close the form and refresh the list.</div>}
      {!bootstrap && !!ownerChoices.length && <label>Authorize with<select aria-label="Owner authorization" value={chosenOwner?.id ?? ""} disabled={busy} onChange={event => setOwnerChoice(event.target.value)}>{ownerChoices.map(choice => <option key={choice.id} value={choice.id}>{choice.label}</option>)}</select><span className="field-help">Choose an existing owner to approve this transaction.</span></label>}
      {!canAuthorize && !registry.isPending && !missingHistory && <div role="alert" className="notice">{bootstrap ? `Connect ${scope.wallet} to register your first signer.` : chosenOwner ? `Connect ${signerAddress(chosenOwner.leaf)} to authorize this transaction.` : "Connect an active owner wallet or import recovery metadata to use an existing owner passkey."}</div>}
      <div className="row"><Button className={editor === "revoke" ? "danger-button" : undefined} disabled={blocked || (editor !== "revoke" && !valid) || (editor !== "register" && !previous)} onClick={submit}>{busy ? "Working…" : editor === "revoke" ? "Confirm revoke" : editor === "change" ? "Save changes" : "Register signer"}</Button><Button variant="outline" disabled={busy} onClick={() => setEditor(null)}>Cancel</Button></div>
    </div>}
    {registry.change.isPending && <div className="notice signer-notice" role="status" aria-live="polite"><strong>{registry.phase}</strong><p>{Math.floor(registry.elapsed / 60)}m {registry.elapsed % 60}s elapsed.</p>{registry.submittedHash ? <p className="mono">Transaction submitted: {registry.submittedHash}</p> : <p>Browser proof generation can take several minutes. Keep this tab open.</p>}</div>}
    {(recovery.pending.length > 0 || recovery.drafts.length > 0) && <div className="notice signer-notice"><p>Submitted signer transactions are checked automatically. If a transaction was interrupted, recheck its receipt to restore the confirmed signer.</p><Button variant="outline" disabled={busy} onClick={() => registry.resolve.mutate()}>Check pending receipts</Button></div>}
    {error && <div role="alert" className="notice signer-notice">{errorText(error)}</div>}
    {passkeyError && <div role="alert" className="notice signer-notice">{passkeyError}</div>}
    {confirmed && <div role="status" className="transaction-status signer-notice">{confirmed}<span className="backup-reminder">Export an updated recovery file below.</span></div>}
  </section>;
}
