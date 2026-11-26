import { useEffect, useMemo, useState } from "react";
import { config } from "../lib/config";
import type { KeystoreLeafRecord } from "../lib/keystore";
import type { RegistrySnapshot } from "../lib/registry";
import { canSaveRegistryHints } from "../lib/registry-sync";
import { saveSignerRevocations, type RecoveryData } from "../lib/storage";

export function inspectSigners(snapshot: RegistrySnapshot, records: KeystoreLeafRecord[], secret: string) {
  const active: KeystoreLeafRecord[] = [];
  const revoked: KeystoreLeafRecord[] = [];
  const unverified: { record: KeystoreLeafRecord; reason: string }[] = [];
  for (const record of records) {
    if (BigInt(record.keystore.signer.address) === 0n) continue;
    try {
      if (snapshot.state.isActive(record, secret)) active.push(record);
      else revoked.push(record);
    } catch (error) {
      unverified.push({ record, reason: error instanceof Error ? error.message : "Unable to verify signer status" });
    }
  }
  return { active, revoked, unverified };
}

export type CheckedSigners = ReturnType<typeof inspectSigners>;

export function useSignerStatus(
  snapshot: RegistrySnapshot | undefined,
  recovery: RecoveryData | undefined,
  secret: string | undefined,
  fetching: boolean,
) {
  // Account nicknames and pending transactions can change independently of signer history.
  const records = recovery?.leaves;
  const revision = useMemo(() => JSON.stringify(records), [records]);
  const [check, setCheck] = useState<{
    snapshot: RegistrySnapshot;
    revision: string;
    secret: string;
    signers: CheckedSigners;
  }>();
  const current = check && check.snapshot === snapshot && check.revision === revision && check.secret === secret
    ? check.signers
    : undefined;

  useEffect(() => {
    if (fetching || !snapshot || !recovery || !secret || current) return;
    // Let the saved configurations render while the status check is queued.
    const timer = setTimeout(() => {
      const signers = inspectSigners(snapshot, recovery.leaves, secret);
      setCheck({ snapshot, revision, secret, signers });
    }, 0);
    return () => clearTimeout(timer);
  }, [snapshot, recovery, revision, secret, fetching, current]);

  useEffect(() => {
    if (fetching || !recovery || !current || !snapshot) return;
    try {
      saveSignerRevocations(recovery, current, () => config.deploymentStartBlock === undefined || canSaveRegistryHints(snapshot, config.deploymentStartBlock));
    } catch {
      // A browser storage failure can only affect the provisional list.
    }
  }, [recovery, current, fetching, snapshot]);

  return current;
}
