import { useState } from "react";
import { errorText } from "../lib/errors";
import { useAccount } from "wagmi";
import { isAddress, zeroHash, type Address, type Hex } from "viem";
import { inspectWitnesses } from "../hooks/witnesses";
import { useRegistry } from "../hooks/useRegistry";
import { readRecovery, type RecoveryScope } from "../lib/storage";
import type { KeystoreIdentity, SignerConfig } from "../lib/keystore";
import { Button } from "./button";
import { Input } from "./input";
import { Card } from "./card";
import { AccountsPanel } from "./accounts-panel";
export function RegistryPanel({
  scope,
  identity,
}: {
  scope: RecoveryScope;
  identity: KeystoreIdentity;
}) {
  const { address: connected } = useAccount();
  const registry = useRegistry(scope);
  const [signer, setSigner] = useState(scope.wallet);
  const [owner, setOwner] = useState(true);
  const [ecdsa, setEcdsa] = useState(true);
  const [vk, setVk] = useState<string>(zeroHash);
  const [permission, setPermission] = useState<string>(zeroHash);
  const [selected, setSelected] = useState("");
  const recovery = registry.data?.recovery ?? readRecovery(scope);
  const records = recovery.leaves;
  const previous = records.find(
    (r) => `${r.epoch}:${r.leafIndex}` === selected,
  );
  const ownerWitnesses = inspectWitnesses(
    registry.data?.snapshot,
    [...records]
      .reverse()
      .filter(
        (r) =>
          r.keystore.signer.is_owner &&
          r.keystore.signer.ecdsa_enabled &&
          !!connected &&
          BigInt(r.keystore.signer.address) === BigInt(connected),
      ),
    identity.nullifyingSecret,
  );
  const ownerLeaf = ownerWitnesses.usable[0];
  const allOwners = inspectWitnesses(
    registry.data?.snapshot,
    records.filter(
      (r) => r.keystore.signer.is_owner && r.keystore.signer.ecdsa_enabled,
    ),
    identity.nullifyingSecret,
  ).usable;
  const removesLastOwner =
    !!previous &&
    allOwners.length === 1 &&
    allOwners[0].epoch === previous.epoch &&
    allOwners[0].leafIndex === previous.leafIndex;
  const ownerWarning = removesLastOwner
    ? !owner || !ecdsa
      ? "Updating with these flags removes the last usable ECDSA owner. You will be unable to manage this keystore afterward."
      : "Deleting this signer removes the last usable ECDSA owner. You will be unable to manage this keystore afterward."
    : undefined;
  const bootstrap = registry.data?.initialNonceUsed === false;
  const missingHistory =
    registry.data?.initialNonceUsed === true && records.length === 0;
  const valid =
    isAddress(signer) &&
    /^0x[\da-f]{64}$/i.test(vk) &&
    /^0x[\da-f]{64}$/i.test(permission);
  const change = (remove = false) =>
    registry.change.mutate({
      identity,
      owner: ownerLeaf,
      previous,
      signer: remove
        ? {
            address: "0x0000000000000000000000000000000000000000",
            isOwner: false,
            ecdsaEnabled: false,
            authProofVkHash: zeroHash,
            permissionHash: zeroHash,
          }
        : ({
            address: (bootstrap ? scope.wallet : signer) as Address,
            isOwner: owner,
            ecdsaEnabled: ecdsa,
            authProofVkHash: vk as Hex,
            permissionHash: permission as Hex,
          } satisfies SignerConfig),
    });
  return (
    <>
      {bootstrap && (
        <div className="sticky-register notice">
          Registration required · Configure your first signer below. The initial
          signer address is your identity wallet.
        </div>
      )}
      <Card className="stack">
        <div>
          <div className="eyebrow">02 / Registry</div>
          <h2>Signer configuration</h2>
          <p>
            {registry.data?.initialNonceUsed === false
              ? "Register your first signer to begin."
              : registry.data?.initialNonceUsed === true
                ? "Initial registration is used. Manage your confirmed signers below."
                : "Loading registration status…"}
          </p>
        </div>
        {!ownerLeaf &&
          ownerWitnesses.unsupportedReasons.map((reason) => (
            <div role="alert" className="notice" key={reason}>
              {reason}
            </div>
          ))}
        {missingHistory && (
          <div className="notice">
            Initial registration is already used. Import the original recovery
            history before making registry changes.
          </div>
        )}
        <label>
          Confirmed leaf
          <select
            value={selected}
            onChange={(event) => {
              setSelected(event.target.value);
              const r = records.find(
                (x) => `${x.epoch}:${x.leafIndex}` === event.target.value,
              );
              if (r) {
                setSigner(
                  r.keystore.signer.address.startsWith("0x")
                    ? r.keystore.signer.address
                    : `0x${BigInt(r.keystore.signer.address).toString(16).padStart(40, "0")}`,
                );
                setOwner(r.keystore.signer.is_owner);
                setEcdsa(r.keystore.signer.ecdsa_enabled);
                setVk(
                  `0x${BigInt(r.keystore.signer.auth_proof_vk_hash).toString(16).padStart(64, "0")}`,
                );
                setPermission(
                  `0x${BigInt(r.keystore.signer.permission_hash).toString(16).padStart(64, "0")}`,
                );
              }
            }}
          >
            <option value="">New signer</option>
            {records.map((r) => (
              <option
                key={`${r.epoch}:${r.leafIndex}`}
                value={`${r.epoch}:${r.leafIndex}`}
              >
                Epoch {r.epoch}, leaf {r.leafIndex}
              </option>
            ))}
          </select>
        </label>
        <label>
          Signer address
          <Input
            disabled={bootstrap}
            value={bootstrap ? scope.wallet : signer}
            onChange={(e) => setSigner(e.target.value)}
          />
        </label>
        <div className="row">
          <label>
            <input
              type="checkbox"
              checked={owner}
              onChange={(e) => setOwner(e.target.checked)}
            />
            Owner
          </label>
          <label>
            <input
              type="checkbox"
              checked={ecdsa}
              onChange={(e) => setEcdsa(e.target.checked)}
            />
            ECDSA
          </label>
        </div>
        <label>
          Verification key hash
          <Input value={vk} onChange={(e) => setVk(e.target.value)} />
        </label>
        <label>
          Permission hash
          <Input
            value={permission}
            onChange={(e) => setPermission(e.target.value)}
          />
        </label>
        {ownerWarning && (
          <div role="alert" className="notice">
            {ownerWarning}
          </div>
        )}
        {registry.change.isPending && (
          <div className="notice" role="status" aria-live="polite">
            <strong>{registry.phase}</strong>
            <p>
              {Math.floor(registry.elapsed / 60)}m {registry.elapsed % 60}s
              elapsed.
            </p>
            {registry.submittedHash ? (
              <p>Transaction submitted: {registry.submittedHash}</p>
            ) : (
              <p>
                No transaction has been submitted yet. Browser proof generation
                can take several minutes. Keep this tab open.
              </p>
            )}
          </div>
        )}
        <div className="row">
          <Button
            disabled={
              missingHistory ||
              !valid ||
              !registry.data ||
              registry.change.isPending ||
              recovery.pending.length > 0
            }
            onClick={() => change()}
          >
            {registry.change.isPending
              ? "Working…"
              : previous
                ? "Update signer"
                : "Register signer"}
          </Button>
          <Button
            variant="outline"
            disabled={
              !previous ||
              !registry.data ||
              registry.change.isPending ||
              recovery.pending.length > 0
            }
            onClick={() => change(true)}
          >
            Delete signer
          </Button>
          <Button variant="outline" onClick={() => registry.refetch()}>
            Refresh
          </Button>
        </div>
        {(recovery.pending.length > 0 || recovery.drafts.length > 0) && (
          <div className="notice">
            Registry drafts are retained in recovery. Check receipts to
            reconcile confirmed writes. Drafts with an unused nonce and no
            matching event are archived; recheck if a wallet transaction
            confirms later.
            <Button
              variant="outline"
              disabled={registry.resolve.isPending}
              onClick={() => registry.resolve.mutate()}
            >
              Resolve pending receipts
            </Button>
          </div>
        )}
        {(registry.error ||
          registry.change.error ||
          registry.resolve.error) && (
          <div role="alert" className="notice">
            {errorText(
              registry.error ?? registry.change.error ?? registry.resolve.error,
            )}
          </div>
        )}
        {registry.change.data && (
          <div className="mono">Confirmed {registry.change.data}</div>
        )}
      </Card>
      <AccountsPanel
        scope={scope}
        identity={identity}
        snapshot={registry.data?.snapshot}
      />
    </>
  );
}
