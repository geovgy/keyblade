import { useEffect, useRef, useState } from "react";
import { Pencil, Plus, RefreshCw, ShieldCheck, Trash2, X } from "lucide-react";
import { useAccount } from "wagmi";
import { isAddress, toHex, zeroAddress, zeroHash, type Address, type Hex } from "viem";
import { errorText } from "../lib/errors";
import { inspectWitnesses } from "../hooks/witnesses";
import type { useRegistry } from "../hooks/useRegistry";
import { readRecovery, type RecoveryScope } from "../lib/storage";
import { FIELD, type KeystoreIdentity, type KeystoreLeafRecord, type SignerConfig } from "../lib/keystore";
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
  const [permission, setPermission] = useState<string>(zeroHash);
  const [confirmed, setConfirmed] = useState("");
  const editorRef = useRef<HTMLDivElement>(null);
  const recovery = registry.data?.recovery ?? readRecovery(scope);
  const witnesses = inspectWitnesses(registry.data?.snapshot, recovery.leaves, identity.nullifyingSecret);
  // Revocation writes a zero-address replacement. It is history, not a signer.
  const signers = witnesses.usable.filter(leaf => BigInt(leaf.keystore.signer.address) !== 0n);
  const previous = signers.find(leaf => leafId(leaf) === selected);
  const owners = signers.filter(leaf => leaf.keystore.signer.is_owner && leaf.keystore.signer.ecdsa_enabled);
  const ownerLeaf = owners.find(leaf => connected && BigInt(leaf.keystore.signer.address) === BigInt(connected));
  const bootstrap = registry.data?.initialNonceUsed === false;
  const missingHistory = registry.data?.initialNonceUsed === true && recovery.leaves.length === 0;
  const canAuthorize = bootstrap
    ? connected?.toLowerCase() === scope.wallet.toLowerCase()
    : !!ownerLeaf;
  const busy = registry.change.isPending || registry.resolve.isPending;
  const blocked = busy || !registry.data || missingHistory || recovery.pending.length > 0 || !canAuthorize;
  const removesLastOwner = !!previous && owners.length === 1 && leafId(owners[0]) === leafId(previous);
  const losesOwner = removesLastOwner && (editor === "revoke" || !owner || !ecdsa || BigInt(previous.keystore.signer.address) !== BigInt(isAddress(signer) ? signer : zeroAddress));
  const valid = isAddress(signer) && BigInt(signer) !== 0n && fieldHash(vk) && fieldHash(permission);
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
    setSelected(leaf ? leafId(leaf) : "");
    setSigner(leaf ? signerAddress(leaf) : bootstrap ? scope.wallet : "");
    setOwner(leaf?.keystore.signer.is_owner ?? bootstrap);
    setEcdsa(leaf?.keystore.signer.ecdsa_enabled ?? true);
    setVk(leaf ? toHex(BigInt(leaf.keystore.signer.auth_proof_vk_hash), { size: 32 }) : zeroHash);
    setPermission(leaf ? toHex(BigInt(leaf.keystore.signer.permission_hash), { size: 32 }) : zeroHash);
    setEditor(action);
  }
  function submit() {
    if (blocked || !editor || (editor !== "register" && !previous)) return;
    const action = editor;
    registry.change.mutate({
      identity,
      owner: ownerLeaf,
      previous,
      signer: action === "revoke"
        ? { address: zeroAddress, isOwner: false, ecdsaEnabled: false, authProofVkHash: zeroHash, permissionHash: zeroHash }
        : { address: (bootstrap ? scope.wallet : signer) as Address, isOwner: owner, ecdsaEnabled: ecdsa, authProofVkHash: vk as Hex, permissionHash: permission as Hex } satisfies SignerConfig,
    }, { onSuccess: () => {
      setEditor(null);
      setSelected("");
      setConfirmed(action === "revoke" ? "Signer revoked." : action === "change" ? "Signer updated. The list is up to date." : "Signer registered and added to your keystore.");
    } });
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
    {!canAuthorize && !registry.isPending && !missingHistory && <div className="notice signer-notice">{bootstrap ? `Connect ${scope.wallet} to register your first signer.` : "Connect an active ECDSA owner wallet to register, change, or revoke signers."}</div>}
    {witnesses.unsupportedReasons.map(reason => <div role="alert" className="notice signer-notice" key={reason}>{reason}</div>)}
    <div className="signer-table-scroll">
      <table className="signer-table" aria-label="Keystore signers" aria-busy={registry.isFetching}>
        <thead><tr><th scope="col">Signer address</th><th scope="col">Permissions</th><th scope="col">Role</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          {signers.map(leaf => <tr key={leafId(leaf)}>
            <td><code className="signer-address">{signerAddress(leaf)}</code><div className="signer-detail">{leaf.keystore.signer.ecdsa_enabled ? "ECDSA" : "Custom proof"}{connected && BigInt(connected) === BigInt(leaf.keystore.signer.address) ? " · Connected wallet" : ""}</div></td>
            <td><span className="permission-label">{leaf.keystore.signer.is_owner ? "Full access" : BigInt(leaf.keystore.signer.permission_hash) === 0n ? "No execution permission" : "Custom permission"}</span>
              {BigInt(leaf.keystore.signer.permission_hash) !== 0n && <code className="permission-hash" title="Registered permission hash">{toHex(BigInt(leaf.keystore.signer.permission_hash), { size: 32 })}</code>}
            </td>
            <td><span className={`role-badge${leaf.keystore.signer.is_owner ? " owner" : ""}`}>{leaf.keystore.signer.is_owner && <ShieldCheck size={12} aria-hidden="true" />}{leaf.keystore.signer.is_owner ? "Owner" : "Signer"}</span></td>
            <td><div className="signer-actions"><Button variant="outline" size="sm" disabled={blocked} onClick={() => openEditor("change", leaf)} aria-label={`Change signer ${signerAddress(leaf)}`}><Pencil size={13} aria-hidden="true" /> Change</Button>
              <Button variant="outline" size="sm" className="danger-action" disabled={blocked} onClick={() => openEditor("revoke", leaf)} aria-label={`Revoke signer ${signerAddress(leaf)}`}><Trash2 size={13} aria-hidden="true" /> Revoke</Button></div></td>
          </tr>)}
          {!signers.length && <tr><td colSpan={4} className="signers-empty">{registry.isPending ? "Loading signers…" : registry.error ? "Could not load signers. Try refreshing." : missingHistory ? "Restore your recovery file to see your signers." : "No active signers. Register a signer to authorize your accounts."}</td></tr>}
        </tbody>
      </table>
    </div>
    {editor && <div className="signer-editor stack" ref={editorRef} tabIndex={-1} role="region" aria-label={editor === "revoke" ? "Revoke signer" : editor === "change" ? "Change signer" : "Register new signer"}>
      <div className="editor-heading"><h3>{editor === "revoke" ? "Revoke signer" : editor === "change" ? "Change signer" : "Register new signer"}</h3><button type="button" className="copy-address" aria-label="Close signer form" disabled={busy} onClick={() => setEditor(null)}><X size={18} /></button></div>
      {editor === "revoke" ? <p>Revoke access for <code className="mono">{signer}</code>? This signer will no longer be able to authorize your accounts.</p> : <>
        <label>Signer address<Input value={bootstrap ? scope.wallet : signer} disabled={busy || bootstrap} placeholder="0x…" spellCheck={false} onChange={event => setSigner(event.target.value)} /></label>
        <div className="row signer-flags"><label><input type="checkbox" checked={owner} disabled={busy} onChange={event => setOwner(event.target.checked)} /> Owner</label><label><input type="checkbox" checked={ecdsa} disabled={busy} onChange={event => setEcdsa(event.target.checked)} /> ECDSA</label></div>
        <p className="field-help">Owners can manage signers and authorize transactions. Other signers need a custom permission.</p>
        <div className="signer-hash-fields"><label>Permission hash<Input value={permission} disabled={busy} spellCheck={false} onChange={event => setPermission(event.target.value)} /><span className="field-help">Use a zero hash for an unrestricted owner.</span></label>
          <label>Verification key hash<Input value={vk} disabled={busy} spellCheck={false} onChange={event => setVk(event.target.value)} /><span className="field-help">Use a zero hash for ECDSA signing.</span></label></div>
        {!valid && signer && <p role="alert" className="field-help">Enter a nonzero Ethereum address and 32-byte hashes smaller than the circuit field.</p>}
      </>}
      {losesOwner && <div role="alert" className="notice">{editor === "revoke" || !owner || !ecdsa ? "This removes the last usable ECDSA owner. You will be unable to manage this keystore afterward." : "This changes the last ECDSA owner address. Make sure you control the new wallet to keep managing your keystore."}</div>}
      {editor !== "register" && !previous && <div role="alert" className="notice">This signer is no longer active. Close the form and refresh the list.</div>}
      <div className="row"><Button className={editor === "revoke" ? "danger-button" : undefined} disabled={blocked || (editor !== "revoke" && !valid) || (editor !== "register" && !previous)} onClick={submit}>{busy ? "Working…" : editor === "revoke" ? "Confirm revoke" : editor === "change" ? "Save changes" : "Register signer"}</Button><Button variant="outline" disabled={busy} onClick={() => setEditor(null)}>Cancel</Button></div>
    </div>}
    {registry.change.isPending && <div className="notice signer-notice" role="status" aria-live="polite"><strong>{registry.phase}</strong><p>{Math.floor(registry.elapsed / 60)}m {registry.elapsed % 60}s elapsed.</p>{registry.submittedHash ? <p className="mono">Transaction submitted: {registry.submittedHash}</p> : <p>Browser proof generation can take several minutes. Keep this tab open.</p>}</div>}
    {(recovery.pending.length > 0 || recovery.drafts.length > 0) && <div className="notice signer-notice"><p>Submitted signer transactions are checked automatically. If a transaction was interrupted, recheck its receipt to restore the confirmed signer.</p><Button variant="outline" disabled={busy} onClick={() => registry.resolve.mutate()}>Check pending receipts</Button></div>}
    {error && <div role="alert" className="notice signer-notice">{errorText(error)}</div>}
    {confirmed && <div role="status" className="transaction-status signer-notice">{confirmed}<span className="backup-reminder">Export an updated recovery file below.</span></div>}
  </section>;
}
