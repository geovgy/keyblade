import {
  UnsupportedWitnessError,
  type RegistrySnapshot,
} from "../lib/registry";
import type { KeystoreLeafRecord } from "../lib/keystore";
export function inspectWitnesses(
  snapshot: RegistrySnapshot | undefined,
  records: KeystoreLeafRecord[],
  secret: string,
) {
  const usable: KeystoreLeafRecord[] = [];
  const reasons = new Set<string>();
  if (snapshot)
    for (const record of records) {
      try {
        snapshot.state.witness(record, secret);
        usable.push(record);
      } catch (error) {
        if (error instanceof UnsupportedWitnessError)
          reasons.add(error.message);
      }
    }
  return { usable, unsupportedReasons: [...reasons] };
}
