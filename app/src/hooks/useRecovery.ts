import { useCallback, useMemo, useSyncExternalStore } from "react";
import { emptyRecovery, parseRecovery, recoveryRevision, subscribeRecovery, type RecoveryScope } from "../lib/storage";

export function useRecovery(scope?: RecoveryScope) {
  const subscribe = useCallback((notify: () => void) => scope ? subscribeRecovery(scope, notify) : () => {}, [scope]);
  const getSnapshot = useCallback(() => scope ? recoveryRevision(scope) : null, [scope]);
  const revision = useSyncExternalStore(subscribe, getSnapshot);

  return useMemo(() => {
    if (!scope) return undefined;
    return revision ? parseRecovery(revision, scope) : emptyRecovery(scope);
  }, [scope, revision]);
}
