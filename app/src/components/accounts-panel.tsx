import { useEffect, useId, useRef, useState } from "react";
import { skipToken, useQuery } from "@tanstack/react-query";
import { useAccount } from "wagmi";
import { ArrowUpRight, Check, ChevronRight, Copy, Pencil, Plus, RefreshCw, ShieldCheck, Trash2, Wallet } from "lucide-react";
import { errorText } from "../lib/errors";
import { formatEther, formatGwei, isAddress, maxUint256, parseEther, toHex, type Hex } from "viem";
import { config } from "../lib/config";
import { executionChain } from "../lib/wallet";
import { accountExecutionData, type AccountExecution } from "../lib/aa";
import type { KeystoreIdentity, KeystoreLeafRecord } from "../lib/keystore";
import type { RecoveryData, RecoveryScope } from "../lib/storage";
import type { RegistrySnapshot } from "../lib/registry";
import { credentialForSigner, isPasskeySigner } from "../lib/passkey";
import { decodeSignerPermission, matchesPermissionCalldata } from "../lib/signer-permission";
import { stealthAccountName } from "../lib/stealth-accounts";
import { DEFAULT_VERIFICATION_GAS_FLOOR, gasInputPatterns, parseGasOverrides, userOperationGasFields, type GasInputs, type GasOverrides } from "../lib/user-operation-gas";
import type { CheckedSigners } from "../hooks/useSignerStatus";
import { useAccounts } from "../hooks/useAccounts";
import { useAccountBalances } from "../hooks/useAccountBalances";
import { Button } from "./button";
import { Input } from "./input";
import { Card } from "./card";
import { NicknameEditor } from "./nickname-editor";

const shortAddress = (address: string) => `${address.slice(0, 8)}…${address.slice(-6)}`;
const signerAddress = (address: string) => toHex(BigInt(address), { size: 20 });
const supportsSigning = ({ keystore: { signer } }: KeystoreLeafRecord) =>
  BigInt(signer.address) !== 0n && (signer.ecdsa_enabled || isPasskeySigner(signer));
const validBytes = (value: string) => /^0x([\da-f]{2})*$/i.test(value);
const emptyCall = { target: "", amount: "0", data: "0x" };
const verificationGasFloor = config.verificationGasFloor ?? DEFAULT_VERIFICATION_GAS_FLOOR;
type CallFields = typeof emptyCall & { id: number };

function buildExecution(fields: CallFields[]): AccountExecution | undefined {
  try {
    const calls = fields.map(({ target, amount, data }) => {
      const value = parseEther(amount);
      if (!isAddress(target) || value < 0n || value > maxUint256 || !validBytes(data))
        throw new Error("Invalid call");
      return { target, value, data: data.replace(/^0X/, "0x") as Hex };
    });
    return calls.length === 1 ? calls[0] : { batch: calls };
  } catch {
    return undefined;
  }
}

export function AccountsPanel({ scope, identity, recovery, snapshot, signers, checkedSigners, statusUnavailable }: {
  scope: RecoveryScope;
  identity: KeystoreIdentity;
  recovery: RecoveryData;
  snapshot?: RegistrySnapshot;
  signers: KeystoreLeafRecord[];
  checkedSigners: CheckedSigners | undefined;
  statusUnavailable: boolean;
}) {
  const accounts = useAccounts(scope, identity, recovery, snapshot);
  const balances = useAccountBalances(accounts.accounts);
  const { address: connected } = useAccount();
  const [accountId, setAccountId] = useState("");
  const [renaming, setRenaming] = useState(false);
  const [leafId, setLeafId] = useState("");
  const [authMode, setAuthMode] = useState<"ecdsa" | "passkey" | "">("");
  const [calls, setCalls] = useState<CallFields[]>([{ id: 0, ...emptyCall }]);
  const [expandedCallId, setExpandedCallId] = useState<number>();
  const callFieldsId = useId();
  const nextCallId = useRef(1);
  const [gasInputs, setGasInputs] = useState<GasInputs>({});
  const [gasOptionsOpen, setGasOptionsOpen] = useState(false);
  const [sponsor, setSponsor] = useState(false);
  const [stageAccountId, setStageAccountId] = useState("");
  const [copied, setCopied] = useState("");
  const [copyError, setCopyError] = useState("");
  const record = accounts.accounts.find(a => a.id === accountId) ?? accounts.accounts[0];
  const feeQuote = useQuery({
    queryKey: ["user-operation-fees", config.executionChainId, config.pimlicoUrl],
    queryFn: accounts.getFeeQuote ?? skipToken,
    enabled: gasOptionsOpen && !!record,
    staleTime: 30_000,
    refetchOnWindowFocus: false,
    retry: false,
  });
  const gasPlaceholders: GasInputs = {
    callGasLimit: "210000",
    verificationGasLimit: "500000",
    preVerificationGas: "450000",
    ...(feeQuote.data && {
      maxFeePerGas: formatGwei(feeQuote.data.maxFeePerGas),
      maxPriorityFeePerGas: formatGwei(feeQuote.data.maxPriorityFeePerGas),
    }),
  };
  const selectedIndex = accounts.accounts.findIndex(account => account.id === record?.id);
  const selectedBalance = balances[selectedIndex];
  const leaves = signers.filter(supportsSigning);
  const statusLabel = statusUnavailable ? "Status unavailable" : "Checking status";
  const leaf = leaves.find(l => `${l.epoch}:${l.leafIndex}` === leafId) ??
    leaves.find(l => connected && BigInt(l.keystore.signer.address) === BigInt(connected)) ?? leaves[0];
  const selectedLeafId = leaf ? `${leaf.epoch}:${leaf.leafIndex}` : "";
  const permissionHash = leaf ? BigInt(leaf.keystore.signer.permission_hash) : 0n;
  const savedPermission = recovery.permissions?.[String(permissionHash)];
  const permission = savedPermission ?? "0x";
  const validPermission = !!leaf && (savedPermission !== undefined || (leaf.keystore.signer.is_owner && permissionHash === 0n));
  const pending = record ? accounts.pending.filter(p =>
    p.operation.sender.toLowerCase() === record.aaAddress.toLowerCase()) : [];
  const busy = accounts.execute.isPending || accounts.retry.isPending || accounts.refresh.isPending;
  const explorer = executionChain.blockExplorers?.default.url;
  const matchingWallet = !!leaf && !!connected && BigInt(leaf.keystore.signer.address) === BigInt(connected);
  const supportsBothMethods = !!leaf?.keystore.signer.ecdsa_enabled && isPasskeySigner(leaf.keystore.signer);
  const method = (supportsBothMethods && authMode) || (leaf?.keystore.signer.ecdsa_enabled ? "ecdsa" : "passkey");
  const credential = leaf ? credentialForSigner(recovery.passkeys, leaf.keystore.signer, window.location.hostname) : undefined;
  const canSign = !!checkedSigners && (method === "passkey" ? !!credential : matchingWallet && !!leaf?.keystore.signer.ecdsa_enabled);
  const preload = accounts.preload;
  const canPreload = !!record && canSign;
  useEffect(() => {
    if (canPreload) return preload(method);
  }, [canPreload, method, preload]);
  const execution = buildExecution(calls);
  const batch = calls.length > 1;
  let permissionMatchesCall = true;
  if (execution && leaf && !leaf.keystore.signer.is_owner && validPermission) {
    try { permissionMatchesCall = matchesPermissionCalldata(decodeSignerPermission(permission).callData, accountExecutionData(execution)); }
    catch { permissionMatchesCall = false; }
  }
  let gasOverrides: GasOverrides | undefined;
  let gasError = "";
  try { gasOverrides = parseGasOverrides(gasInputs, verificationGasFloor); }
  catch (error) { gasError = errorText(error); }
  const valid = !!execution && canSign && validPermission && permissionMatchesCall && !!gasOverrides;

  function updateCall(id: number, field: keyof typeof emptyCall, value: string) {
    setCalls(current => current.map(call => call.id === id ? { ...call, [field]: value } : call));
  }
  function addCall() {
    const id = nextCallId.current++;
    setCalls(current => [...current, { id, ...emptyCall }]);
    setExpandedCallId(id);
  }
  function removeCall(index: number) {
    const remaining = calls.filter((_, position) => position !== index);
    setCalls(remaining);
    if (expandedCallId === calls[index].id) {
      setExpandedCallId((remaining[index] ?? remaining[index - 1]).id);
    }
  }
  function selectAccount(id: string) {
    setAccountId(id);
    setRenaming(false);
    setCalls([{ id: 0, ...emptyCall }]); setExpandedCallId(undefined); setGasInputs({});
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
                  <strong>{stealthAccountName(index, account.nickname)}</strong>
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
                <span className="network-tag">{executionChain.name}</span>
              </div>
              <div className="builder-account-address">
                <div className="builder-account-details">
                  <strong>{stealthAccountName(selectedIndex, record.nickname)}</strong>
                  <code>{record.aaAddress}</code>
                </div>
                <button type="button" className="icon-action" aria-label="Rename stealth account" title="Rename stealth account"
                  disabled={busy || renaming} onClick={() => setRenaming(true)}>
                  <Pencil size={16} aria-hidden="true" />
                </button>
                <button type="button" className="copy-address" aria-label="Copy account address" onClick={async () => {
                  try { await navigator.clipboard.writeText(record.aaAddress); setCopied(record.aaAddress); }
                  catch { setCopyError("Could not copy the address. Select it above to copy manually."); }
                }}>
                  {copied === record.aaAddress ? <Check size={16} /> : <Copy size={16} />}
                </button>
              </div>
              {renaming && <NicknameEditor key={record.id} label="Stealth account nickname" nickname={record.nickname} disabled={busy}
                onCancel={() => setRenaming(false)} onSave={nickname => { accounts.rename(record, nickname); setRenaming(false); }} />}
              <div className="selected-account-balance"><span>Available balance</span><strong>{selectedBalance?.isError ? "Balance unavailable" : selectedBalance?.data !== undefined ? <>{formatEther(selectedBalance.data)} <span>ETH</span></> : "Loading…"}</strong>
                {selectedBalance?.isError && <button type="button" className="text-link" onClick={() => selectedBalance.refetch()}>Retry balance</button>}
              </div>
              <div className="builder-form">
                <label>
                  <span className="field-label"><ShieldCheck size={15} aria-hidden="true" />Registered signer
                    <span className="field-label-note" role="status">{checkedSigners ? `${leaves.length} active` : statusLabel}</span></span>
                  <select value={selectedLeafId} onChange={event => { setLeafId(event.target.value); setAuthMode(""); }} disabled={busy || !leaves.length}>
                    {!leaves.length && <option value="">{checkedSigners ? "No active signer available" : "No saved signer"}</option>}
                    {leaves.map(l => <option key={`${l.epoch}:${l.leafIndex}`} value={`${l.epoch}:${l.leafIndex}`}>
                      {signerAddress(l.keystore.signer.address)} · {isPasskeySigner(l.keystore.signer) ? "Passkey" : "Wallet"} · {l.keystore.signer.is_owner ? "Owner" : "Limited access"}
                    </option>)}
                  </select>
                </label>
                {supportsBothMethods && <label>Sign with<select aria-label="Transaction authorization" disabled={busy} value={method} onChange={event => setAuthMode(event.target.value as "ecdsa" | "passkey")}><option value="ecdsa">Connected wallet</option><option value="passkey">Passkey</option></select></label>}
                {checkedSigners && leaf && <p className="field-help signer-help">{method === "passkey" ? credential ? "Your passkey will approve the transaction once gas is estimated." : "Import this passkey’s recovery metadata and open its original site to sign." : matchingWallet ? "Connected wallet is ready to authorize this account." : `Connect ${shortAddress(signerAddress(leaf.keystore.signer.address))} to authorize this transaction.`}</p>}
                {!leaves.length && checkedSigners && <div role="alert" className="notice">
                  {[...new Set(checkedSigners.unverified.filter(({ record }) => supportsSigning(record)).map(({ reason }) => reason))].join(" ") || <>Register an active signer in <a href="/settings">Settings</a> to send transactions.</>}
                </div>}
                {!!pending.length && <div role="status" className="notice">This account has a pending transaction.{!busy && " Resolve it below before sending another."}</div>}
                <div className="transaction-calls">
                  {calls.map((call, index) => {
                    const callName = `Call #${index + 1}`;
                    const fieldsId = `${callFieldsId}-${call.id}`;
                    const expanded = !batch || expandedCallId === call.id;
                    return <div key={call.id} className={batch ? "batch-call" : undefined}>
                      {batch && <div className="transaction-call-heading">
                        <h4><button type="button" className="transaction-call-toggle" aria-expanded={expanded} aria-controls={fieldsId}
                          onClick={() => setExpandedCallId(expanded ? undefined : call.id)}>
                          <ChevronRight size={16} aria-hidden="true" /> {callName}
                        </button></h4>
                        <button type="button" className="icon-action transaction-call-remove" aria-label={`Remove call ${index + 1}`} title={`Remove call ${index + 1}`}
                          disabled={busy} onClick={() => removeCall(index)}>
                          <Trash2 size={16} aria-hidden="true" />
                        </button>
                      </div>}
                      <fieldset id={fieldsId} aria-label={batch ? callName : "Transaction call"} className="transaction-call" hidden={!expanded} disabled={busy}>
                        <div className="transaction-fields">
                          <label>Destination address<Input value={call.target} placeholder="0x…" spellCheck={false} onChange={e => updateCall(call.id, "target", e.target.value)} /></label>
                          <label>Amount <span className="amount-input"><Input aria-label="Amount in ETH" value={call.amount} inputMode="decimal" onChange={e => updateCall(call.id, "amount", e.target.value)} /><span>ETH</span></span></label>
                        </div>
                        <label>Calldata<textarea className="calldata-input" value={call.data} rows={4} spellCheck={false} onChange={e => updateCall(call.id, "data", e.target.value)} /></label>
                      </fieldset>
                    </div>;
                  })}
                  <p className="field-help">Use 0x for a transfer, or paste encoded calldata to call a contract.</p>
                  <div className="row">
                    <Button type="button" variant="outline" size="sm" disabled={busy} onClick={addCall}><Plus size={15} aria-hidden="true" /> Add call</Button>
                    {batch && <p className="field-help">Calls run in order. If one fails, the batch reverts.</p>}
                  </div>
                </div>
                {leaf && !validPermission && <p className="field-help signer-help">{permissionHash === 0n && !leaf.keystore.signer.is_owner ? "This signer has no execution permission." : "Import a recovery file containing this signer’s permission or update its limits in Settings."}</p>}
                {!permissionMatchesCall && <p role="alert" className="field-help signer-help">This signer’s permission doesn’t match the {batch ? "batch" : "transaction"} calldata.</p>}
                <details className="transaction-options" onToggle={event => setGasOptionsOpen(event.currentTarget.open)}>
                  <summary>Gas limits (optional)</summary>
                  <div className="transaction-options-content">
                    <p className="field-help">Gas limits are automatic. Advanced users can enter optional overrides below.</p>
                    {config.sponsorshipEnabled && <label className="sponsor-option"><input type="checkbox" checked={sponsor} disabled={busy} onChange={e => setSponsor(e.target.checked)} />Request gas sponsorship</label>}
                    <div className="gas-fields">
                      {userOperationGasFields.map(({ name, label, unit }) => (
                        <label key={name}>{label}{unit === "gwei" ? " (gwei)" : ""}<Input value={gasInputs[name] ?? ""}
                          placeholder={gasPlaceholders[name]}
                          inputMode={unit === "gwei" ? "decimal" : "numeric"} disabled={busy}
                          onChange={event => {
                            const value = event.target.value;
                            if (gasInputPatterns[unit].test(value)) setGasInputs(current => ({ ...current, [name]: value }));
                          }} /></label>
                      ))}
                    </div>
                    <p className="field-help">A custom verification gas limit must be at least {verificationGasFloor.toLocaleString("en-US")}.</p>
                    {feeQuote.isError && <p role="status" className="field-help">Fee quote unavailable.</p>}
                    <p className="field-help">{config.localDemo ? "Fund this account address using the local faucet before sending." : config.sponsorshipEnabled ? "Fund this account for gas unless sponsorship is available." : "Fund this account for gas before sending."}</p>
                  </div>
                </details>
                {gasError && <p role="alert" className="field-help">{gasError}</p>}
                <div className="builder-submit">
                  <p>Approve one signature after gas estimation. Then the app generates your transaction proof.</p>
                  <Button disabled={!valid || busy || !snapshot || !!pending.length} onClick={() => {
                    if (leaf && execution && gasOverrides) { setStageAccountId(record.id); accounts.execute.mutate({ record, leaf, ...execution, permission, sponsor, authMode: method, gasOverrides }); }
                  }}>{busy ? "Preparing transaction…" : batch ? "Prove & send batch" : "Prove & send"}<ArrowUpRight size={16} aria-hidden="true" /></Button>
                </div>
                {accounts.stage && stageAccountId === record.id && <div role="status" className="transaction-status">
                  {typeof accounts.stage === "string" ? accounts.stage : <>
                    Operation confirmed. {explorer
                      ? <a href={`${explorer}/tx/${accounts.stage.transactionHash}`} target="_blank" rel="noreferrer">{accounts.stage.transactionHash}</a>
                      : <code>{accounts.stage.transactionHash}</code>}
                  </>}
                </div>}
                {pending.map(p => <div key={`${p.userOpHash}:${p.signatureHash}`} className="notice pending-transaction">
                  <strong>Pending transaction</strong><div className="mono">{p.userOpHash}</div>
                  {!busy && <>
                    <div className="row"><Button variant="outline" onClick={() => { setStageAccountId(record.id); accounts.retry.mutate(p); }}>Check / retry</Button>
                      {leaf && canSign && validPermission && <Button variant="outline" disabled={!gasOverrides} onClick={() => {
                        setStageAccountId(record.id);
                        accounts.refresh.mutate({ pending: p, leaf, sponsor, permission, authMode: method, gasOverrides });
                      }}>Refresh proof</Button>}</div>
                    {leaf && canSign && validPermission && <p>A refreshed proof keeps the same transaction and nonce. Only one attempt can execute.</p>}
                  </>}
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
