import { afterAll, beforeEach, expect, test } from "bun:test";
import { getAddress, zeroHash, type Address } from "viem";
import { getUserOperationHash } from "viem/account-abstraction";
import {
  createIdentity,
  hash,
  makeKeystore,
  registryLeaf,
} from "../src/lib/keystore";
import { serializePending, type Operation } from "../src/lib/aa";
import {
  appendConfirmedLeaf,
  emptyRecovery,
  importRecovery,
  localIdentities,
  parseRecovery,
  readRecovery,
  renameIdentity,
  renameStealthAccount,
  saveRecovery,
  savePasskey,
  savePendingWrite,
  saveStealthAccount,
  type RecoveryScope,
} from "../src/lib/storage";
import { savedReplacement } from "../src/hooks/registryRecovery";
import { registryQueryKey } from "../src/hooks/useRegistry";
import { passkeyFixture } from "../../circuits/test/passkey-fixture";
import { passkeySignerAddress } from "../src/lib/passkey";
import { encodeSignerPermission, signerPermissionHash } from "../src/lib/signer-permission";
const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
const values = new Map<string, string>();
const storage = {
  get length() {
    return values.size;
  },
  key(index: number) {
    return [...values.keys()][index] ?? null;
  },
  getItem(key: string) {
    return values.get(key) ?? null;
  },
  setItem(key: string, value: string) {
    values.set(key, value);
  },
  removeItem(key: string) {
    values.delete(key);
  },
  clear() {
    values.clear();
  },
};
beforeEach(() => {
  values.clear();
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: storage,
  });
});
afterAll(() => {
  if (original) Object.defineProperty(globalThis, "localStorage", original);
  else Reflect.deleteProperty(globalThis, "localStorage");
});
const wallet = getAddress("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd");
const registry = getAddress("0x1234567890abcdef1234567890abcdef12345678");
const scope: RecoveryScope = { chainId: 42, registry, wallet };
const identity = createIdentity(wallet, `0x${"01".repeat(64)}1b`);
const fixture = () => ({ ...emptyRecovery(scope), identity });
test("nicknames survive recovery export and local edits take precedence on import", () => {
  saveRecovery(fixture());
  const account = {
    id: "account",
    blinding: "7",
    aaAddress: wallet,
    accountAddress: String(hash([identity.accountAddress, 7n])),
    keystoreAccount: identity.accountAddress,
    factory: registry,
    implementation: registry,
    executionChainId: 1,
    sourceChainId: String(scope.chainId),
    factoryNonce: "0",
  };
  saveStealthAccount(scope, account);
  const legacy = readRecovery(scope);

  renameIdentity(scope, "  Work  ");
  renameStealthAccount(scope, account, "  Treasury  ");
  const backup = parseRecovery(JSON.stringify(readRecovery(scope)), scope);
  expect(backup.identity).toEqual(identity);
  expect(backup.identityNickname).toBe("Work");
  expect(backup.accounts).toEqual([{ ...account, nickname: "Treasury" }]);

  importRecovery(legacy);
  expect(readRecovery(scope).identityNickname).toBe("Work");
  expect(readRecovery(scope).accounts).toEqual(backup.accounts);

  renameIdentity(scope, "");
  renameStealthAccount(scope, account, " ");
  importRecovery(backup);
  expect(readRecovery(scope).identityNickname).toBe("");
  expect(readRecovery(scope).accounts[0].nickname).toBe("");

  values.clear();
  importRecovery(backup);
  expect(readRecovery(scope).identityNickname).toBe("Work");
  expect(readRecovery(scope).accounts).toEqual(backup.accounts);
});
test("passkey metadata survives cancelled registration, recovery export/import and legacy recovery merge", () => {
  saveRecovery(fixture());
  const publicKey = passkeyFixture().assertion.publicKey;
  const credential = { id: "0x010203" as const, publicKey, rpId: "localhost", signerAddress: passkeySignerAddress(publicKey) };
  savePasskey(scope, credential);
  const exported = JSON.stringify(readRecovery(scope));
  expect(parseRecovery(exported, scope).passkeys).toEqual([credential]);
  expect(readRecovery(scope).pending).toEqual([]); // Enrollment does not submit or create transaction drafts.
  const legacy = JSON.parse(JSON.stringify(fixture())); delete legacy.passkeys;
  importRecovery(legacy);
  expect(readRecovery(scope).passkeys).toEqual([credential]);
  values.clear(); importRecovery(parseRecovery(exported, scope));
  expect(readRecovery(scope).passkeys).toEqual([credential]);
  const before = [...values.values()][0];
  const otherKey = passkeyFixture({ scalar: 2 }).assertion.publicKey;
  expect(() => savePasskey(scope, { ...credential, publicKey: otherKey, signerAddress: passkeySignerAddress(otherKey) })).toThrow("Conflicting");
  expect([...values.values()][0]).toBe(before);
  expect(() => savePasskey(scope, { ...credential, signerAddress: passkeySignerAddress(otherKey) })).toThrow("binding");
});
function leaf(nonce: string, index: string, owner = true) {
  const keystore = makeKeystore(identity, {
    address: wallet,
    isOwner: owner,
    ecdsaEnabled: true,
    authProofVkHash: zeroHash,
    permissionHash: zeroHash,
  });
  return {
    keystore,
    epoch: "0",
    leafIndex: index,
    nonce,
    registryLeaf: String(registryLeaf(keystore)),
  };
}
test("permission details survive confirmation and an older recovery import", () => {
  const permission = encodeSignerPermission({ account: wallet, startTime: "", endTime: "", callData: "0x" });
  const record = leaf("1", "1", false);
  const hash = String(signerPermissionHash(permission));
  record.keystore.signer.permission_hash = hash;
  record.registryLeaf = String(registryLeaf(record.keystore));
  saveRecovery(fixture());
  expect(() => savePendingWrite(scope, { id: "wrong", record: leaf("1", "1") }, permission)).toThrow("does not match");
  savePendingWrite(scope, { id: "limited", record }, permission);
  expect(readRecovery(scope).permissions).toEqual({ [hash]: permission });
  appendConfirmedLeaf(scope, record, "limited");
  importRecovery({ ...fixture(), leaves: [record] });
  expect(readRecovery(scope).permissions).toEqual({ [hash]: permission });
  const tampered = { ...readRecovery(scope), permissions: { "1": permission } };
  expect(() => parseRecovery(JSON.stringify(tampered), scope)).toThrow("invalid");
});
test("import merges all confirmed history and does not resurrect a confirmed draft", () => {
  const current = fixture();
  current.leaves = [leaf("0", "0")];
  saveRecovery(current);
  const backup = fixture();
  backup.leaves = [leaf("1", "1", false)];
  backup.pending = [{ id: "old", record: current.leaves[0] }];
  importRecovery(backup);
  expect(readRecovery(scope).leaves).toHaveLength(2);
  expect(readRecovery(scope).pending).toHaveLength(0);
});
test("valid backup replaces corrupt local data; invalid backup leaves corruption untouched", () => {
  saveRecovery(fixture());
  const key = [...values.keys()][0];
  values.set(key, "broken json");
  const invalid = { ...fixture(), version: 2 } as unknown as ReturnType<
    typeof fixture
  >;
  expect(() => importRecovery(invalid)).toThrow();
  expect(values.get(key)).toBe("broken json");
  importRecovery(fixture());
  expect(readRecovery(scope).identity).toEqual(identity);
});
test("storage access errors propagate rather than taking a blank recovery baseline", () => {
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      ...storage,
      getItem() {
        throw new Error("storage unavailable");
      },
    },
  });
  expect(() => importRecovery(fixture())).toThrow("storage unavailable");
});
test("scope casing shares storage and normalized registry query identity", () => {
  saveRecovery(fixture());
  const lower = {
    ...scope,
    wallet: wallet.toLowerCase(),
    registry: registry.toLowerCase(),
  };
  expect(readRecovery(lower).identity?.ethAddress.toLowerCase()).toBe(
    wallet.toLowerCase(),
  );
  expect(localIdentities(42, registry.toLowerCase())).toHaveLength(1);
  expect(registryQueryKey(scope)).toEqual(registryQueryKey(lower));
  const backup = {
    ...fixture(),
    scope: lower,
    identity: { ...identity, ethAddress: wallet.toLowerCase() as Address },
  };
  importRecovery(backup);
  expect(values.size).toBe(1);
});
test("different identity, scope and conflicting confirmed leaves cannot replace good history", () => {
  const current = fixture();
  current.leaves = [leaf("0", "0")];
  saveRecovery(current);
  const backup = fixture();
  backup.leaves = [leaf("0", "0", false)];
  expect(() => importRecovery(backup)).toThrow("Conflicting confirmed leaf");
  expect(readRecovery(scope).leaves).toEqual(current.leaves);
  const mismatched = {
    ...fixture(),
    identity: { ...identity, nullifyingSecret: "1" },
  };
  expect(() => importRecovery(mismatched)).toThrow();
  expect(() =>
    parseRecovery(JSON.stringify(current), { ...scope, chainId: 43 }),
  ).toThrow();
});
test("a confirmed saved replacement must match nonce and actual event position", () => {
  const draft = { id: "draft", record: leaf("0", "0") };
  const replacement = leaf("0", "1", false);
  const event = {
    registryLeaf: BigInt(replacement.registryLeaf),
    epoch: 0n,
    registryIndex: 1n,
  };
  expect(savedReplacement(draft, [replacement], event)).toBe(true);
  expect(savedReplacement(draft, [{ ...replacement, nonce: "1" }], event)).toBe(
    false,
  );
  expect(
    savedReplacement(draft, [replacement], { ...event, registryIndex: 2n }),
  ).toBe(false);
  expect(savedReplacement(draft, [draft.record], event)).toBe(false);
});
test("operation merge preserves different proof signatures for one hash and deduplicates EntryPoint casing", () => {
  const operation: Operation = {
    sender: wallet,
    nonce: 0n,
    callData: "0x",
    signature: "0x1234",
    callGasLimit: 1n,
    verificationGasLimit: 1n,
    preVerificationGas: 1n,
    maxFeePerGas: 1n,
    maxPriorityFeePerGas: 1n,
  };
  const userOpHash = getUserOperationHash({
    userOperation: operation,
    entryPointAddress: registry,
    entryPointVersion: "0.8",
    chainId: 43,
  });
  const first = serializePending({ operation, userOpHash }, 43, registry);
  const second = serializePending(
    { operation: { ...operation, signature: "0x5678" }, userOpHash },
    43,
    registry.toLowerCase() as Address,
  );
  const current = fixture();
  current.operations = [
    { factory: wallet, implementation: registry, pending: first },
  ];
  saveRecovery(current);
  const backup = fixture();
  backup.operations = [
    { factory: wallet, implementation: registry, pending: second },
    {
      factory: wallet,
      implementation: registry,
      pending: { ...first, entryPoint: registry.toLowerCase() as Address },
    },
  ];
  importRecovery(backup);
  expect(readRecovery(scope).operations).toHaveLength(2);
  expect(
    new Set(readRecovery(scope).operations.map((o) => o.pending.signatureHash))
      .size,
  ).toBe(2);
});
