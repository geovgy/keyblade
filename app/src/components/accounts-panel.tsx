import { useEffect, useState } from "react";
import { useAccount } from "wagmi";
import { ArrowUpRight, Check, ChevronRight, Copy, Plus, RefreshCw, ShieldCheck, Wallet } from "lucide-react";
import { errorText } from "../lib/errors";
import { formatEther, isAddress, parseEther, toHex, type Address, type Hex } from "viem";
import { config } from "../lib/config";
import type { KeystoreIdentity } from "../lib/keystore";
import type { RecoveryScope } from "../lib/storage";
import type { RegistrySnapshot } from "../lib/registry";
import { readRecovery } from "../lib/storage";
import { credentialForSigner, isPasskeySigner } from "../lib/passkey";
import { signerPermissionHash } from "../lib/signer-permission";
import { stealthAccountName } from "../lib/stealth-accounts";
import { inspectWitnesses } from "../hooks/witnesses";
import { useAccounts } from "../hooks/useAccounts";
import { useAccountBalances } from "../hooks/useAccountBalances";
import { Button } from "./button";
import { Input } from "./input";
import { Card } from "./card";

const shortAddress = (address: string) => `${address.slice(0, 8)}…${address.slice(-6)}`;
const signerAddress = (address: string) => toHex(BigInt(address), { size: 20 });
const validBytes = (value: string) => /^0x([\da-f]{2})*$/i.test(value);

export function AccountsPanel({ scope, identity, snapshot }: {
  scope: RecoveryScope;
  identity: KeystoreIdentity;
  snapshot?: RegistrySnapshot;
}) {
  const accounts = useAccounts(scope, identity, snapshot);
  const balances = useAccountBalances(accounts.accounts);
  const { address: connected } = useAccount();
  const [accountId, setAccountId] = useState("");
  const [leafId, setLeafId] = useState("");
  const [authMode, setAuthMode] = useState<"ecdsa" | "passkey" | "">("");
  const [target, setTarget] = useState("");
  const [value, setValue] = useState("0");
  const [data, setData] = useState("0x");
  const [manualPermission, setManualPermission] = useState<{ signer: string; value: string }>();
  const [sponsor, setSponsor] = useState(false);
  const [stageAccountId, setStageAccountId] = useState("");
  const [copied, setCopied] = useState("");
  const [copyError, setCopyError] = useState("");
  const record = accounts.accounts.find(a => a.id === accountId) ?? accounts.accounts[0];
  const selectedBalance = balances[accounts.accounts.findIndex(account => account.id === record?.id)];
  const recovery = readRecovery(scope);
  const witnesses = inspectWitnesses(
    snapshot,
    recovery.leaves.filter(l => l.keystore.signer.ecdsa_enabled || isPasskeySigner(l.keystore.signer)),
    identity.nullifyingSecret,
  );
  const leaves = witnesses.usable;
  const leaf = leaves.find(l => `${l.epoch}:${l.leafIndex}` === leafId) ??
    leaves.find(l => connected && BigInt(l.keystore.signer.address) === BigInt(connected)) ?? leaves[0];
  const selectedLeafId = leaf ? `${leaf.epoch}:${leaf.leafIndex}` : "";
  const permissionHash = leaf ? BigInt(leaf.keystore.signer.permission_hash) : 0n;
  const registeredPermission = recovery.permissions?.[String(permissionHash)];
  const permission = manualPermission?.signer === selectedLeafId ? manualPermission.value.replace(/^0X/, "0x") : registeredPermission ?? "0x";
  const validPermission = !!leaf && (leaf.keystore.signer.is_owner || permission !== "0x") && validBytes(permission) &&
    signerPermissionHash(permission as Hex) === permissionHash;
  const pending = record ? accounts.pending.filter(p =>
    p.operation.sender.toLowerCase() === record.aaAddress.toLowerCase()) : [];
  const busy = accounts.execute.isPending || accounts.retry.isPending || accounts.refresh.isPending;
  const matchingWallet = !!leaf && !!connected && BigInt(leaf.keystore.signer.address) === BigInt(connected);
  const method = authMode || (leaf?.keystore.signer.ecdsa_enabled ? "ecdsa" : "passkey");
  const credential = leaf ? credentialForSigner(recovery.passkeys, leaf.keystore.signer, window.location.hostname) : undefined;
  const canSign = method === "passkey" ? !!credential : matchingWallet && !!leaf?.keystore.signer.ecdsa_enabled;
  const preload = accounts.preload;
  const canPreload = !!record && canSign;
  useEffect(() => {
    if (canPreload) return preload(method);
  }, [canPreload, method, preload]);
  let valid = false;
  try {
    valid = !!record && !!leaf && canSign && isAddress(target) &&
      parseEther(value) >= 0n && validBytes(data) && validPermission;
  } catch { /* Invalid form values keep submission disabled. */ }
  function selectAccount(id: string) {
    setAccountId(id);
    setTarget(""); setValue("0"); setData("0x"); setManualPermission(undefined);
    setSponsor(false); setCopyError("");
    accounts.execute.reset(); accounts.retry.reset(); accounts.refresh.reset();
  }
  const error = accounts.create.error ?? accounts.execute.error ?? accounts.retry.error ?? accounts.refresh.error;

  return (
    <Card className="accounts-workspace">
      <div className="accounts-heading">
        <div>
          <div className="eyebrow">Execution accounts</div>
          <h2>Stealth accounts</h2>
          <p>Choose an account. Build and send a transaction.</p>
        </div>
        <div className="row"><span className="account-count">{accounts.accounts.length} saved</span>
          <Button variant="outline" size="sm" aria-label="Refresh balances" disabled={!balances.length || balances.some(balance => balance.isFetching)} onClick={() => balances.forEach(balance => { void balance.refetch(); })}><RefreshCw size={15} aria-hidden="true" /></Button>
        </div>
      </div>
      <div className="accounts-layout">
        <aside className="accounts-sidebar" aria-label="Stealth accounts">
          <div className="accounts-sidebar-heading">
            <span>Your accounts</span>
            <span>{String(accounts.accounts.length).padStart(2, "0")}</span>
          </div>
          <Button className="new-account-button" disabled={accounts.create.isPending || busy}
            onClick={() => accounts.create.mutate(undefined, { onSuccess: created => selectAccount(created.id) })}>
            <Plus size={16} aria-hidden="true" />
            {accounts.create.isPending ? "Creating…" : "Create stealth account"}
          </Button>
          <div className="account-list">
            {accounts.accounts.map((account, index) => {
              const balance = balances[index];
              return (
              <button type="button" key={account.id} className={`account-list-item${record?.id === account.id ? " selected" : ""}`}
                aria-pressed={record?.id === account.id} disabled={busy}
                onClick={() => selectAccount(account.id)}>
                <span className="account-avatar"><Wallet size={18} aria-hidden="true" /></span>
                <span className="account-list-text">
                  <strong>{stealthAccountName(index)}</strong>
                  <span className="account-address-short">{shortAddress(account.aaAddress)}</span>
                  <span className="account-balance">{balance?.isError ? "Balance unavailable" : balance?.data !== undefined ? `${formatEther(balance.data)} ETH` : "Loading balance…"}</span>
                </span>
                <ChevronRight className="account-chevron" size={16} aria-hidden="true" />
              </button>
              );
            })}
            {!accounts.accounts.length && <div className="account-list-empty">Your accounts will appear here.</div>}
          </div>
          <p className="account-list-footnote">New accounts are deployed with their first transaction. Export a recovery file after creating one.</p>
        </aside>
        <section className="transaction-builder" aria-label="Transaction builder">
          {!record ? (
            <div className="builder-empty">
              <span className="builder-empty-icon"><Wallet size={26} aria-hidden="true" /></span>
              <h3>Create your first stealth account</h3>
              <p>Generate an address to receive funds and open its transaction builder.</p>
            </div>
          ) : (
            <>
              <div className="builder-heading">
                <div><span className="eyebrow">Selected account</span><h3>Transaction builder</h3></div>
                <span className="network-tag">{config.localDemo ? "Local network" : `Chain ${config.executionChainId}`}</span>
              </div>
              <div className="builder-account-address">
                <code>{record.aaAddress}</code>
                <button type="button" className="copy-address" aria-label="Copy account address" onClick={async () => {
                  try { await navigator.clipboard.writeText(record.aaAddress); setCopied(record.aaAddress); }
                  catch { setCopyError("Could not copy the address. Select it above to copy manually."); }
                }}>
                  {copied === record.aaAddress ? <Check size={16} /> : <Copy size={16} />}
                </button>
              </div>
              <div className="selected-account-balance"><span>Available balance</span><strong>{selectedBalance?.isError ? "Balance unavailable" : selectedBalance?.data !== undefined ? <>{formatEther(selectedBalance.data)} <span>ETH</span></> : "Loading…"}</strong>
                {selectedBalance?.isError && <button type="button" className="text-link" onClick={() => selectedBalance.refetch()}>Retry balance</button>}
              </div>
              <div className="builder-form">
                <label>
                  <span className="field-label"><ShieldCheck size={15} aria-hidden="true" />Registered signer
                    <span className="field-label-note">{leaves.length} active</span></span>
                  <select value={selectedLeafId} onChange={event => { setLeafId(event.target.value); setAuthMode(""); setManualPermission(undefined); }} disabled={busy || !leaves.length}>
                    {!leaves.length && <option value="">{snapshot ? "No active signer available" : "Loading signers…"}</option>}
                    {leaves.map(l => <option key={`${l.epoch}:${l.leafIndex}`} value={`${l.epoch}:${l.leafIndex}`}>
                      {signerAddress(l.keystore.signer.address)} · {isPasskeySigner(l.keystore.signer) ? "Passkey" : "Wallet"} · {l.keystore.signer.is_owner ? "Owner" : "Limited access"}
                    </option>)}
                  </select>
                </label>
                {leaf?.keystore.signer.ecdsa_enabled && isPasskeySigner(leaf.keystore.signer) && <label>Sign with<select aria-label="Transaction authorization" disabled={busy} value={method} onChange={event => setAuthMode(event.target.value as "ecdsa" | "passkey")}><option value="ecdsa">Connected wallet</option><option value="passkey">Passkey</option></select></label>}
                {leaf && <p className="field-help signer-help">{method === "passkey" ? credential ? "Your passkey will approve the transaction once gas is estimated." : "Import this passkey’s recovery metadata and open its original site to sign." : matchingWallet ? "Connected wallet is ready to authorize this account." : `Connect ${shortAddress(signerAddress(leaf.keystore.signer.address))} to authorize this transaction.`}</p>}
                {!leaves.length && snapshot && <div role="alert" className="notice">
                  {witnesses.unsupportedReasons.join(" ") || <>Register an active signer in <a href="/settings">Settings</a> to send transactions.</>}
                </div>}
                {!!pending.length && <div role="status" className="notice">This account has a pending transaction. Resolve it below before sending another.</div>}
                <div className="transaction-fields">
                  <label>Destination address<Input value={target} placeholder="0x…" spellCheck={false} disabled={busy} onChange={e => setTarget(e.target.value)} /></label>
                  <label>Amount <span className="amount-input"><Input aria-label="Amount in ETH" value={value} inputMode="decimal" disabled={busy} onChange={e => setValue(e.target.value)} /><span>ETH</span></span></label>
                </div>
                <label>Calldata<textarea className="calldata-input" value={data} rows={4} spellCheck={false} disabled={busy} onChange={e => setData(e.target.value)} /></label>
                <p className="field-help">Use 0x for a transfer, or paste encoded calldata to call a contract.</p>
                {leaf && !validPermission && <p className="field-help signer-help">{permissionHash === 0n && !leaf.keystore.signer.is_owner ? "This signer has no execution permission." : "Enter this signer’s registered permission under Permissions & gas options."}</p>}
                <details className="transaction-options">
                  <summary>Permissions &amp; gas options</summary>
                  <div className="transaction-options-content">
                    <label>Encoded permission<Input value={permission} disabled={busy} onChange={e => setManualPermission({ signer: selectedLeafId, value: e.target.value })} /></label>
                    <p className="field-help">{registeredPermission ? "Loaded from your signer’s recovery data." : "Use 0x for an unrestricted owner. For a signer with account limits, enter its registered permission."}</p>
                    {config.sponsorshipEnabled && <label className="sponsor-option"><input type="checkbox" checked={sponsor} disabled={busy} onChange={e => setSponsor(e.target.checked)} />Request gas sponsorship</label>}
                    <p className="field-help">{config.localDemo ? "Fund this account address using the local faucet before sending." : config.sponsorshipEnabled ? "Fund this account for gas unless sponsorship is available." : "Fund this account for gas before sending."}</p>
                  </div>
                </details>
                <div className="builder-submit">
                  <p>Approve one signature after gas estimation. Then the app generates your transaction proof.</p>
                  <Button disabled={!valid || busy || !snapshot || !!pending.length} onClick={() => {
                    if (leaf) { setStageAccountId(record.id); accounts.execute.mutate({ record, leaf, target: target as Address, value: parseEther(value), data: data as Hex, permission: permission as Hex, sponsor, authMode: method }); }
                  }}>{busy ? "Preparing transaction…" : "Prove & send"}<ArrowUpRight size={16} aria-hidden="true" /></Button>
                </div>
                {accounts.stage && stageAccountId === record.id && <div role="status" className="transaction-status">{accounts.stage}</div>}
                {pending.map(p => <div key={`${p.userOpHash}:${p.signatureHash}`} className="notice pending-transaction">
                  <strong>Pending transaction</strong><div className="mono">{p.userOpHash}</div>
                  <div className="row"><Button variant="outline" disabled={busy} onClick={() => { setStageAccountId(record.id); accounts.retry.mutate(p); }}>Check / retry</Button>
                    <Button variant="outline" disabled={busy || !leaf || !canSign || !validPermission} onClick={() => {
                      if (leaf) { setStageAccountId(record.id); accounts.refresh.mutate({ pending: p, leaf, sponsor, permission: permission as Hex, authMode: method }); }
                    }}>Refresh proof</Button></div>
                  <p>A refreshed proof keeps the same transaction and nonce. Only one attempt can execute.</p>
                </div>)}
              </div>
            </>
          )}
        </section>
      </div>
      {(error || copyError) && <div role="alert" className="notice accounts-error">{error ? errorText(error) : copyError}</div>}
    </Card>
  );
}
