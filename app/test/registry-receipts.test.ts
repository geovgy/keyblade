import { expect, test } from "bun:test";
import { encodeAbiParameters, encodeEventTopics, parseAbiParameters, toHex, zeroHash, type TransactionReceipt } from "viem";
import { confirmedRegistryLeaf } from "../src/hooks/registryRecovery";
import { inspectSigners } from "../src/hooks/useSignerStatus";
import { createIdentity, makeKeystore, nonceNullifier, registryLeaf, updateNullifier, type KeystoreLeafRecord } from "../src/lib/keystore";
import { RegistryState, registryAbi, type RegistrySnapshot } from "../src/lib/registry";

const wallet = "0x1234567890123456789012345678901234567890";
const registry = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
const scope = { chainId: 31337, wallet, registry };
const identity = createIdentity(wallet, `0x${"01".repeat(64)}1b`);
const txHash = toHex(123n, { size: 32 });
function leaf(nonce = "0", address = wallet): KeystoreLeafRecord {
  const keystore = makeKeystore(identity, { address: address as typeof wallet, isOwner: true, ecdsaEnabled: true, authProofVkHash: zeroHash, permissionHash: zeroHash });
  return { keystore, epoch: "0", leafIndex: "0", nonce, registryLeaf: String(registryLeaf(keystore)) };
}
function receipt(record: KeystoreLeafRecord, overrides = {}): Pick<TransactionReceipt, "status" | "logs" | "transactionHash"> {
  return {
    status: "success", transactionHash: txHash,
    logs: [{
      address: registry,
      topics: encodeEventTopics({ abi: registryAbi, eventName: "AccountSet", args: { epoch: 2n, registryIndex: 17n, registryLeaf: BigInt(record.registryLeaf) } }),
      data: encodeAbiParameters(parseAbiParameters("uint256, uint256, uint256"), [0n, 123n, nonceNullifier(identity.nullifyingSecret, wallet, record.nonce)]),
      blockHash: zeroHash, blockNumber: 1n, logIndex: 0, transactionIndex: 0, transactionHash: txHash, removed: false,
    }], ...overrides,
  };
}

test("confirmed signer uses actual receipt position rather than its predicted draft position", () => {
  const draft = leaf();
  const { record: confirmed, update } = confirmedRegistryLeaf(scope, identity, { id: "new", record: draft, txHash }, receipt(draft));
  expect(confirmed.epoch).toBe("2");
  expect(confirmed.leafIndex).toBe("17");
  expect(confirmed.txHash).toBe(txHash);
  expect(confirmed.keystore).toEqual(draft.keystore);
  expect(update.previousTreeEpoch).toBe(0n);
  expect(update.updateNullifier).toBe(123n);
});

test("unrelated emitters, nonces and signer leaves cannot confirm a pending signer", () => {
  const draft = leaf();
  const pending = { id: "pending", record: draft };
  const valid = receipt(draft);
  expect(() => confirmedRegistryLeaf({ ...scope, registry: wallet }, identity, pending, valid)).toThrow("Registry event missing");
  expect(() => confirmedRegistryLeaf(scope, identity, pending, receipt(leaf("1")))).toThrow("Registry event missing");
  expect(() => confirmedRegistryLeaf(scope, identity, pending, receipt(leaf("0", registry)))).toThrow("Registry event missing");
});

test("reverted or mismatched transactions never add signers", () => {
  const draft = leaf();
  const pending = { id: "pending", record: draft, txHash };
  expect(() => confirmedRegistryLeaf(scope, identity, pending, receipt(draft, { status: "reverted" }))).toThrow("reverted");
  expect(() => confirmedRegistryLeaf(scope, identity, pending, receipt(draft, { transactionHash: zeroHash }))).toThrow("does not match");
});

test("updates replace active signer configuration and revocations remove it from the signer list", () => {
  const state = new RegistryState();
  const first = leaf();
  function apply(record: KeystoreLeafRecord, previous?: KeystoreLeafRecord) {
    state.apply({ epoch: 0n, registryIndex: BigInt(record.leafIndex), registryLeaf: BigInt(record.registryLeaf), previousTreeEpoch: 0n,
      nonceNullifier: nonceNullifier(identity.nullifyingSecret, wallet, record.nonce),
      updateNullifier: previous ? updateNullifier(identity.nullifyingSecret, previous.leafIndex) : 999n });
  }
  apply(first);
  const updated = { ...leaf("1", registry), leafIndex: "1" };
  apply(updated, first);
  const snapshot = { state } as RegistrySnapshot;
  expect(inspectSigners(snapshot, [first, updated], identity.nullifyingSecret)).toMatchObject({ active: [updated], revoked: [first] });
  const revoked = { ...leaf("2", "0x0000000000000000000000000000000000000000"), leafIndex: "2" };
  apply(revoked, updated);
  expect(inspectSigners(snapshot, [first, updated, revoked], identity.nullifyingSecret).active).toEqual([]);
});
