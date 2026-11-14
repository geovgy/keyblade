import { useState } from "react";
import { errorText } from "../lib/errors";
import { isAddress, parseEther, type Address, type Hex } from "viem";
import type { KeystoreIdentity } from "../lib/keystore";
import type { RecoveryScope } from "../lib/storage";
import type { RegistrySnapshot } from "../lib/registry";
import { readRecovery } from "../lib/storage";
import { inspectWitnesses } from "../hooks/witnesses";
import { useAccounts } from "../hooks/useAccounts";
import { Button } from "./button";
import { Input } from "./input";
import { Card } from "./card";
export function AccountsPanel({
  scope,
  identity,
  snapshot,
}: {
  scope: RecoveryScope;
  identity: KeystoreIdentity;
  snapshot?: RegistrySnapshot;
}) {
  const accounts = useAccounts(scope, identity, snapshot);
  const [accountId, setAccountId] = useState("");
  const [leafId, setLeafId] = useState("");
  const [target, setTarget] = useState("");
  const [value, setValue] = useState("0");
  const [data, setData] = useState("0x");
  const [permission, setPermission] = useState("0x");
  const [sponsor, setSponsor] = useState(false);
  const record = accounts.accounts.find((a) => a.id === accountId);
  const witnesses = inspectWitnesses(
    snapshot,
    readRecovery(scope).leaves.filter((l) => l.keystore.signer.ecdsa_enabled),
    identity.nullifyingSecret,
  );
  const leaves = witnesses.usable;
  const pendingForSender = record
    ? accounts.pending.find(
        (p) =>
          p.operation.sender.toLowerCase() === record.aaAddress.toLowerCase(),
      )
    : undefined;
  const leaf = leaves.find((l) => `${l.epoch}:${l.leafIndex}` === leafId);
  const busy =
    accounts.execute.isPending ||
    accounts.retry.isPending ||
    accounts.refresh.isPending;
  let valid = false;
  try {
    valid =
      !!record &&
      !!leaf &&
      isAddress(target) &&
      parseEther(value) >= 0n &&
      /^0x([\da-f]{2})*$/i.test(data) &&
      /^0x([\da-f]{2})*$/i.test(permission);
  } catch {
    valid = false;
  }
  return (
    <Card className="stack">
      <div>
        <div className="eyebrow">03 / Execution</div>
        <h2>Stealth accounts</h2>
        <p>
          Save a counterfactual account locally before its first UserOperation
          deploys it. Each operation requires two wallet signatures and browser
          proofs.
        </p>
      </div>
      <Button
        disabled={accounts.create.isPending}
        onClick={() => accounts.create.mutate()}
      >
        {accounts.create.isPending ? "Calculating…" : "Save new account"}
      </Button>
      <label>
        Account
        <select
          value={accountId}
          onChange={(e) => setAccountId(e.target.value)}
        >
          <option value="">Select saved account</option>
          {accounts.accounts.map((a) => (
            <option key={a.id} value={a.id}>
              {a.aaAddress}
            </option>
          ))}
        </select>
      </label>
      {!leaves.length &&
        witnesses.unsupportedReasons.map((reason) => (
          <div role="alert" className="notice" key={reason}>
            {reason}
          </div>
        ))}
      {pendingForSender && (
        <div role="status" className="notice">
          This account has a pending operation. Retry it below, or refresh its
          proof for the same transaction and nonce.
        </div>
      )}
      <label>
        Authorization leaf
        <select value={leafId} onChange={(e) => setLeafId(e.target.value)}>
          <option value="">Select active ECDSA signer</option>
          {leaves.map((l) => (
            <option
              key={`${l.epoch}:${l.leafIndex}`}
              value={`${l.epoch}:${l.leafIndex}`}
            >
              Epoch {l.epoch} · leaf {l.leafIndex}
            </option>
          ))}
        </select>
      </label>
      <label>
        Destination
        <Input value={target} onChange={(e) => setTarget(e.target.value)} />
      </label>
      <label>
        Value (ETH)
        <Input value={value} onChange={(e) => setValue(e.target.value)} />
      </label>
      <label>
        Calldata
        <Input value={data} onChange={(e) => setData(e.target.value)} />
      </label>
      <label>
        Encoded permission (0x for unrestricted owner)
        <Input
          value={permission}
          onChange={(e) => setPermission(e.target.value)}
        />
      </label>
      <label>
        <input
          type="checkbox"
          checked={sponsor}
          onChange={(e) => setSponsor(e.target.checked)}
        />
        Request Pimlico sponsorship
      </label>
      <Button
        disabled={!valid || busy || !snapshot || !!pendingForSender}
        onClick={() => {
          if (record && leaf)
            accounts.execute.mutate({
              record,
              leaf,
              target: target as Address,
              value: parseEther(value),
              data: data as Hex,
              permission: permission as Hex,
              sponsor,
            });
        }}
      >
        Prove and send UserOperation
      </Button>
      {accounts.stage && <div role="status">{accounts.stage}</div>}
      {accounts.pending.map((p) => (
        <div key={`${p.userOpHash}:${p.signatureHash}`} className="notice">
          <div className="mono">Pending: {p.userOpHash}</div>
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => accounts.retry.mutate(p)}
          >
            Retry exact signed operation
          </Button>
          <Button
            variant="outline"
            disabled={busy || !leaf || !/^0x([\da-f]{2})*$/i.test(permission)}
            onClick={() => {
              if (leaf)
                accounts.refresh.mutate({
                  pending: p,
                  leaf,
                  sponsor,
                  permission: permission as Hex,
                });
            }}
          >
            Refresh proof for same transaction
          </Button>
          <p>
            A refreshed attempt keeps the same destination, value, calldata and
            nonce. Either attempt can confirm; the account nonce prevents both
            from executing. The bundler may reject a refresh while it still
            tracks the original.
          </p>
        </div>
      ))}
      {(accounts.create.error ||
        accounts.execute.error ||
        accounts.retry.error ||
        accounts.refresh.error) && (
        <div role="alert" className="notice">
          {errorText(
            accounts.create.error ??
              accounts.execute.error ??
              accounts.retry.error ??
              accounts.refresh.error,
          )}
        </div>
      )}
    </Card>
  );
}
