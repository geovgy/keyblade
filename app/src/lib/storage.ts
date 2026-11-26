import { isAddress, type Hex } from "viem";
import {
  accountAddress,
  hash,
  registryLeaf,
  updateNullifier,
  FIELD,
  type KeystoreIdentity,
  type KeystoreLeafRecord,
} from "./keystore";
import { restorePending, type PendingOperation, type AARecord } from "./aa";
import { mergePasskeys, type PasskeyCredential } from "./passkey";
import { decodeSignerPermission, signerPermissionHash } from "./signer-permission";
export type RecoveryScope = {
  chainId: number;
  registry: string;
  wallet: string;
};
type RecoveryDeployment = Pick<RecoveryScope, "chainId" | "registry">;
export type SavedStealthAccount = AARecord & { executionChainId: number; nickname?: string };
export type PendingWrite = {
  id: string;
  record: KeystoreLeafRecord;
  txHash?: `0x${string}`;
};
export type RecoveryData = {
  version: 1;
  scope: RecoveryScope;
  identity?: KeystoreIdentity;
  identityNickname?: string;
  pending: PendingWrite[];
  drafts: PendingWrite[];
  leaves: KeystoreLeafRecord[];
  revokedLeaves?: string[];
  accounts: SavedStealthAccount[];
  passkeys: PasskeyCredential[];
  permissions?: Record<string, Hex>;
  operations: {
    factory: string;
    implementation: string;
    pending: PendingOperation;
  }[];
};
const key = (scope: RecoveryScope) =>
  `eez:recovery:1:${scope.chainId}:${scope.registry.toLowerCase()}:${scope.wallet.toLowerCase()}`;
const stealthAccountKey = (account: SavedStealthAccount) =>
  `${account.executionChainId}:${account.factory.toLowerCase()}:${account.implementation.toLowerCase()}:${account.aaAddress.toLowerCase()}`;
const setupWalletKey = (scope: RecoveryScope) => `eez:setup-wallet:${key(scope)}`;
const identitySelectionKey = (deployment: RecoveryDeployment) =>
  `eez:selected-identity:1:${deployment.chainId}:${deployment.registry.toLowerCase()}`;
const recoveryChanges = new EventTarget();
const leafKey = (record: KeystoreLeafRecord) => `${record.epoch}:${record.leafIndex}:${record.registryLeaf}`;

export function savedSigners(data: RecoveryData) {
  const revoked = new Set(data.revokedLeaves);
  return data.leaves.filter(record => BigInt(record.keystore.signer.address) !== 0n && !revoked.has(leafKey(record)));
}

export function subscribeRecovery(scope: RecoveryScope, notify: () => void) {
  const storageKey = key(scope);
  const onStorage = (event: StorageEvent) => {
    if (event.storageArea === localStorage && (event.key === storageKey || event.key === null)) notify();
  };
  recoveryChanges.addEventListener(storageKey, notify);
  window.addEventListener("storage", onStorage);
  return () => {
    recoveryChanges.removeEventListener(storageKey, notify);
    window.removeEventListener("storage", onStorage);
  };
}

export function recoveryRevision(scope: RecoveryScope) {
  return localStorage.getItem(key(scope));
}

export function readIdentitySelection(deployment: RecoveryDeployment) {
  const key = identitySelectionKey(deployment);
  let wallet: string | null | undefined;
  try { wallet = globalThis.sessionStorage?.getItem(key); }
  catch { /* Fall back to the last explicit browser selection. */ }
  try {
    wallet ??= localStorage.getItem(key);
    if (wallet && isAddress(wallet)) return readRecovery({ ...deployment, wallet }).identity;
  } catch {
    // A missing or unreadable selection leaves the saved identities available to choose.
  }
}

export function saveIdentitySelection(deployment: RecoveryDeployment, wallet: string | undefined, tabOnly = false) {
  const key = identitySelectionKey(deployment);
  // An empty value remembers an explicit return to setup without falling back to another tab's selection.
  const value = wallet?.toLowerCase() ?? "";
  try { globalThis.sessionStorage?.setItem(key, value); }
  catch { /* The current page can still use the selection. */ }
  if (!tabOnly) {
    try { localStorage.setItem(key, value); }
    catch { /* The current tab can still use the selection. */ }
  }
}

export function saveSetupWalletKey(scope: RecoveryScope, privateKey: Hex) {
  sessionStorage.setItem(setupWalletKey(scope), privateKey);
}
export function readSetupWalletKey(scope: RecoveryScope): Hex | undefined {
  const privateKey = globalThis.sessionStorage?.getItem(setupWalletKey(scope));
  return privateKey && /^0x[0-9a-f]{64}$/.test(privateKey) ? privateKey as Hex : undefined;
}
export function discardSetupWalletKey(scope: RecoveryScope) {
  globalThis.sessionStorage?.removeItem(setupWalletKey(scope));
}

const scalar = (value: unknown): value is string =>
  typeof value === "string" && /^\d+$/.test(value) && BigInt(value) < FIELD;
function validLeaf(record: KeystoreLeafRecord): boolean {
  try {
    const k = record.keystore;
    return (
      scalar(record.epoch) &&
      scalar(record.leafIndex) &&
      scalar(record.nonce) &&
      scalar(record.registryLeaf) &&
      (scalar(k.eth_address) || isAddress(k.eth_address)) &&
      scalar(k.nullifying_public_key) &&
      (scalar(k.signer.address) || isAddress(k.signer.address)) &&
      typeof k.signer.is_owner === "boolean" &&
      typeof k.signer.ecdsa_enabled === "boolean" &&
      scalar(k.signer.auth_proof_vk_hash) &&
      scalar(k.signer.permission_hash) &&
      registryLeaf(k).toString() === record.registryLeaf
    );
  } catch {
    return false;
  }
}
export const emptyRecovery = (scope: RecoveryScope): RecoveryData => ({
  version: 1,
  scope,
  leaves: [],
  pending: [],
  drafts: [],
  accounts: [],
  passkeys: [],
  operations: [],
});
export function readRecovery(scope: RecoveryScope): RecoveryData {
  const raw = recoveryRevision(scope);
  return raw ? parseRecovery(raw, scope) : emptyRecovery(scope);
}
export function parseRecovery(raw: string, scope: RecoveryScope): RecoveryData {
  try {
    const data = JSON.parse(raw) as RecoveryData;
    if (
      data.version !== 1 ||
      !data.scope ||
      key(data.scope) !== key(scope) ||
      !Array.isArray(data.leaves) ||
      !data.leaves.every(validLeaf) ||
      !Array.isArray(data.pending) ||
      !data.pending.every(
        (p) =>
          typeof p.id === "string" &&
          validLeaf(p.record) &&
          (!p.txHash || /^0x[\da-f]{64}$/i.test(p.txHash)),
      ) ||
      !Array.isArray(data.accounts)
    )
      throw new Error();
    if (data.revokedLeaves !== undefined) {
      const keys = new Set(data.leaves.map(leafKey));
      if (!Array.isArray(data.revokedLeaves) || !data.revokedLeaves.every(id => keys.has(id))) throw new Error();
    }
    if (
      data.identity &&
      (!isAddress(data.identity.ethAddress) ||
        data.identity.ethAddress.toLowerCase() !== scope.wallet.toLowerCase() ||
        (data.identity.generatedWallet !== undefined && data.identity.generatedWallet !== true) ||
        !scalar(data.identity.nullifyingSecret) ||
        hash([
          data.identity.ethAddress,
          hash([data.identity.nullifyingSecret]),
        ]).toString() !== data.identity.accountAddress)
    )
      throw new Error();
    if (data.identityNickname !== undefined) {
      if (typeof data.identityNickname !== "string") throw new Error();
      data.identityNickname = data.identityNickname.trim();
    }
    for (const a of data.accounts) {
      if (
        !scalar(a.blinding) ||
        BigInt(a.blinding) === 0n ||
        !scalar(a.keystoreAccount) ||
        !scalar(a.accountAddress) ||
        hash([a.keystoreAccount, a.blinding]).toString() !== a.accountAddress ||
        !isAddress(a.aaAddress) ||
        !isAddress(a.factory) ||
        !isAddress(a.implementation) ||
        !Number.isSafeInteger(a.executionChainId) ||
        a.executionChainId <= 0 ||
        a.sourceChainId !== String(scope.chainId) ||
        !scalar(a.factoryNonce) ||
        typeof a.id !== "string" ||
        (a.nickname !== undefined && typeof a.nickname !== "string")
      )
        throw new Error();
      if (a.nickname !== undefined) a.nickname = a.nickname.trim();
    }
    data.drafts ??= [];
    if (
      !Array.isArray(data.drafts) ||
      !data.drafts.every((p) => typeof p.id === "string" && validLeaf(p.record))
    )
      throw new Error();
    data.operations ??= [];
    data.passkeys ??= [];
    if (!Array.isArray(data.passkeys)) throw new Error();
    data.passkeys = mergePasskeys([], data.passkeys);
    if (data.permissions !== undefined) {
      if (!data.permissions || typeof data.permissions !== "object" || Array.isArray(data.permissions)) throw new Error();
      for (const [hash, permission] of Object.entries(data.permissions)) {
        if (typeof permission !== "string" || !/^0x(?:[\da-fA-F]{2})+$/.test(permission) || String(signerPermissionHash(permission)) !== hash) throw new Error();
        decodeSignerPermission(permission);
      }
    }
    if (!Array.isArray(data.operations)) throw new Error();
    for (const op of data.operations) {
      if (!isAddress(op.factory) || !isAddress(op.implementation))
        throw new Error();
      restorePending(op.pending, op.pending.chainId, op.pending.entryPoint);
    }
    if (
      data.identity &&
      [
        ...data.leaves,
        ...data.pending.map((p) => p.record),
        ...data.drafts.map((p) => p.record),
      ].some(
        (r) =>
          accountAddress(r.keystore).toString() !==
          data.identity!.accountAddress,
      )
    )
      throw new Error();
    if (
      data.identity &&
      data.accounts.some(
        (a) => a.keystoreAccount !== data.identity!.accountAddress,
      )
    )
      throw new Error();
    return data;
  } catch {
    throw new Error(
      "Recovery file is invalid or belongs to another wallet, chain, or registry.",
    );
  }
}
export function saveRecovery(data: RecoveryData) {
  const raw = JSON.stringify(data);
  parseRecovery(raw, data.scope);
  const storageKey = key(data.scope);
  localStorage.setItem(storageKey, raw);
  recoveryChanges.dispatchEvent(new Event(storageKey));
}
export function appendConfirmedLeaf(
  scope: RecoveryScope,
  leaf: KeystoreLeafRecord,
  pendingId?: string,
  update?: { previousTreeEpoch: bigint; updateNullifier: bigint },
) {
  const data = readRecovery(scope);
  if (
    !data.leaves.some(
      (x) => x.epoch === leaf.epoch && x.leafIndex === leaf.leafIndex,
    )
  )
    data.leaves.push(leaf);
  if (update && data.identity) {
    const secret = data.identity.nullifyingSecret;
    const previous = data.leaves.find(record => BigInt(record.epoch) === update.previousTreeEpoch &&
      BigInt(record.nonce) < BigInt(leaf.nonce) && updateNullifier(secret, record.leafIndex) === update.updateNullifier);
    if (previous) data.revokedLeaves = [...new Set([...(data.revokedLeaves ?? []), leafKey(previous)])];
  }
  if (pendingId) data.pending = data.pending.filter((p) => p.id !== pendingId);
  if (pendingId) data.drafts = data.drafts.filter((p) => p.id !== pendingId);
  saveRecovery(data);
  if (leaf.nonce === "0" && data.identity?.generatedWallet) discardSetupWalletKey(scope);
}

// A verified active signer can invalidate an earlier revocation hint after a reorg.
export function saveSignerRevocations(data: RecoveryData, { active, revoked }: {
  active: KeystoreLeafRecord[];
  revoked: KeystoreLeafRecord[];
}, canSave = () => true) {
  const prior = new Set(data.revokedLeaves);
  if (revoked.every(record => prior.has(leafKey(record))) && !active.some(record => prior.has(leafKey(record)))) return;
  if (!canSave()) return;

  const latest = readRecovery(data.scope);
  const next = new Set(latest.revokedLeaves);
  for (const record of revoked) next.add(leafKey(record));
  for (const record of active) next.delete(leafKey(record));
  const updated = latest.leaves.map(leafKey).filter(id => next.has(id));
  const saved = new Set(latest.revokedLeaves);
  if (updated.length !== saved.size || updated.some(id => !saved.has(id)))
    saveRecovery({ ...latest, revokedLeaves: updated });
}
export function savePendingWrite(scope: RecoveryScope, pending: PendingWrite, permission?: Hex) {
  const data = readRecovery(scope);
  if (permission) {
    const hash = String(signerPermissionHash(permission));
    if (hash !== pending.record.keystore.signer.permission_hash)
      throw new Error("Permission does not match signer leaf");
    data.permissions = { ...data.permissions, [hash]: permission };
  }
  data.pending = [...data.pending.filter((p) => p.id !== pending.id), pending];
  saveRecovery(data);
}
export function savePasskey(scope: RecoveryScope, credential: PasskeyCredential) {
  const data = readRecovery(scope);
  data.passkeys = mergePasskeys(data.passkeys, [credential]);
  saveRecovery(data);
}
export function saveStealthAccount(
  scope: RecoveryScope,
  account: SavedStealthAccount,
) {
  const data = readRecovery(scope);
  const accountKey = stealthAccountKey(account);
  if (!data.accounts.some(saved => stealthAccountKey(saved) === accountKey)) data.accounts.push(account);
  saveRecovery(data);
}

export function renameStealthAccount(scope: RecoveryScope, account: SavedStealthAccount, nickname: string) {
  const data = readRecovery(scope);
  const accountKey = stealthAccountKey(account);
  const saved = data.accounts.find(item => stealthAccountKey(item) === accountKey);
  if (!saved) throw new Error("This stealth account is no longer saved.");
  saved.nickname = nickname.trim();
  saveRecovery(data);
}

export function renameIdentity(scope: RecoveryScope, nickname: string): KeystoreIdentity {
  const data = readRecovery(scope);
  if (!data.identity) throw new Error("Select a saved identity first.");
  data.identityNickname = nickname.trim();
  saveRecovery(data);
  return data.identity;
}

export function localIdentities(
  chainId: number,
  registry: string,
): RecoveryData[] {
  const result: RecoveryData[] = [];
  for (let i = 0; i < localStorage.length; i++) {
    const k = localStorage.key(i);
    if (!k?.startsWith(`eez:recovery:1:${chainId}:${registry.toLowerCase()}:`))
      continue;
    const raw = localStorage.getItem(k);
    if (!raw) continue;
    try {
      const scope = JSON.parse(raw).scope as RecoveryScope;
      const data = parseRecovery(raw, scope);
      if (data.identity) result.push(data);
    } catch {
      /* A corrupt record can still be restored from a backup. */
    }
  }
  return result;
}

export function importRecovery(data: RecoveryData) {
  data = parseRecovery(JSON.stringify(data), data.scope);
  const raw = localStorage.getItem(key(data.scope));
  let current = emptyRecovery(data.scope);
  if (raw) {
    try {
      current = parseRecovery(raw, data.scope);
    } catch {
      /* A validated backup can replace an unreadable local record. */
    }
  }
  if (
    current.identity &&
    data.identity &&
    current.identity.accountAddress !== data.identity.accountAddress
  )
    throw new Error("Recovery identity mismatch");
  const leaves = new Map(
    current.leaves.map((l) => [`${l.epoch}:${l.leafIndex}`, l]),
  );
  for (const leaf of data.leaves) {
    const id = `${leaf.epoch}:${leaf.leafIndex}`;
    const old = leaves.get(id);
    if (old && old.registryLeaf !== leaf.registryLeaf)
      throw new Error("Conflicting confirmed leaf");
    leaves.set(id, leaf);
  }
  const pending = new Map(
    [...current.pending, ...data.pending].map((p) => [p.id, p]),
  );
  const drafts = new Map(
    [...current.drafts, ...data.drafts].map((p) => [p.id, p]),
  );
  const accounts = new Map(current.accounts.map(account => [stealthAccountKey(account), account]));
  for (const account of data.accounts) {
    const id = stealthAccountKey(account);
    accounts.set(id, { ...account, nickname: accounts.get(id)?.nickname ?? account.nickname });
  }
  const operations = new Map(
    [...current.operations, ...data.operations].map((o) => [
      `${o.pending.chainId}:${o.pending.entryPoint.toLowerCase()}:${o.pending.userOpHash.toLowerCase()}:${o.pending.signatureHash.toLowerCase()}`,
      o,
    ]),
  );
  saveRecovery({
    ...data,
    identity: current.identity?.generatedWallet ? current.identity : data.identity ?? current.identity,
    identityNickname: current.identityNickname ?? data.identityNickname,
    leaves: [...leaves.values()],
    revokedLeaves: [...new Set([...(current.revokedLeaves ?? []), ...(data.revokedLeaves ?? [])])],
    pending: [...pending.values()].filter(
      (p) =>
        ![...leaves.values()].some(
          (l) =>
            l.nonce === p.record.nonce &&
            l.registryLeaf === p.record.registryLeaf,
        ),
    ),
    drafts: [...drafts.values()].filter(
      (p) =>
        ![...leaves.values()].some(
          (l) =>
            l.nonce === p.record.nonce &&
            l.registryLeaf === p.record.registryLeaf,
        ),
    ),
    accounts: [...accounts.values()],
    passkeys: mergePasskeys(current.passkeys, data.passkeys),
    permissions: { ...current.permissions, ...data.permissions },
    operations: [...operations.values()],
  });
}
