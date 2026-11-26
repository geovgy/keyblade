import { expect, spyOn, test } from "bun:test";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { hexToBytes } from "viem";
import artifact from "../../circuits/circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json";
import { hash, registryLeaf, updateNullifier, type KeystoreLeafRecord } from "../src/lib/keystore";
import { RegistryState, registryRoot, formatIMTProof } from "../src/lib/registry";
import { inspectSigners } from "../src/hooks/useSignerStatus";
import { emptyInput, makeKeystore, signHash } from "../../circuits/test/helpers";

const circuit = artifact as CompiledCircuit;
const keystore = makeKeystore();
const digest = `0x${"ab".repeat(32)}` as const;
function fixture(size: number, index: number, epoch = 0n) {
  const state = new RegistryState();
  for (let i = 0; i < size; i++) state.apply({
    epoch, registryIndex: BigInt(i),
    registryLeaf: (index === -1 || i === index) ? registryLeaf(keystore) : BigInt(100 + i),
    previousTreeEpoch: epoch, nonceNullifier: BigInt(1000 + i),
    updateNullifier: BigInt(2000 + i),
  });
  const record: KeystoreLeafRecord = {
    keystore, epoch: String(epoch), leafIndex: String(index), nonce: "0",
    registryLeaf: String(registryLeaf(keystore)),
  };
  return { state, record, tree: state.epoch(epoch) };
}
async function inputsFor(size: number, index: number) {
  const { state, record, tree } = fixture(size, index);
  return {
    auth_tree_epoch: "0", auth_registry_root: String(registryRoot(tree.registry)),
    auth_nullifier_root: String(tree.nullifiers.root), hashed_message: [...hexToBytes(digest)],
    blinding: "0", nullifying_secret: "42", authorization: state.witness(record, "42"),
    signature: await signHash(digest), auth_proof: emptyInput(circuit, "auth_proof"),
  };
}

test("every physical leaf remains selectable as a LeanIMT grows through odd sizes", () => {
  for (const size of [1, 2, 3, 5, 6, 7, 8, 9, 15, 16, 17]) {
    const { state, record: template, tree } = fixture(size, -1, 1n);
    for (let index = 0; index < size; index++) {
      const record = { ...template, leafIndex: String(index) };
      const witness = state.witness(record, "42");
      expect(witness.leaf_index).toBe(String(index));
      expect(witness.registry_size).toBe(String(size));
      expect(witness.registry_siblings).toHaveLength(32);
      expect(witness.registry_siblings.filter(s => s !== "0")).toEqual(tree.registry.generateProof(index).siblings.map(String));
      const inspected = inspectSigners({ state } as Parameters<typeof inspectSigners>[0], [record], "42");
      expect(inspected.active).toEqual([record]);
      expect(inspected.unverified).toEqual([]);
    }
  }
}, 60_000);

test("signer status checks the saved commitment without generating either Merkle proof", () => {
  const { state, record, tree } = fixture(3, 2);
  const registryProof = spyOn(tree.registry, "generateProof");
  const exclusionProof = spyOn(tree.nullifiers, "generateExclusionProof");
  expect(state.isActive(record, "42")).toBe(true);
  expect(() => state.isActive(record, "43")).toThrow("Nullifying secret does not match saved leaf");
  expect(() => state.isActive({ ...record, leafIndex: "1" }, "42")).toThrow("Saved leaf does not match registry history");
  tree.nullifiers.insert(updateNullifier("42", record.leafIndex), 1n);
  expect(state.isActive(record, "42")).toBe(false);
  expect(registryProof).not.toHaveBeenCalled();
  expect(exclusionProof).not.toHaveBeenCalled();
});

test("genuine Noir authorization accepts promoted leaves at their physical indices", async () => {
  for (const [size, index] of [[1, 0], [3, 2], [5, 4], [6, 4], [6, 5], [9, 8]]) {
    const inputs = await inputsFor(size, index);
    const result = await new Noir(circuit).execute(inputs);
    expect(BigInt((result.returnValue as { registry_size: string }).registry_size)).toBe(BigInt(size));
    expect(BigInt((result.returnValue as { auth_roots_hash: string }).auth_roots_hash)).toBe(hash([
      0n, BigInt(inputs.auth_registry_root), BigInt(inputs.auth_nullifier_root),
    ]));
  }
}, 30_000);

test("aliasing a revoked leaf requires a public size that differs from registry state", async () => {
  const inputs = await inputsFor(3, 2);
  const { tree } = fixture(3, 2);
  const revoked = updateNullifier("42", "2");
  tree.nullifiers.insert(revoked, revoked);
  inputs.auth_nullifier_root = String(tree.nullifiers.root);
  inputs.authorization.nullifier_proof = formatIMTProof(tree.nullifiers.generateExclusionProof(updateNullifier("42", "1"))!);
  await expect(new Noir(circuit).execute(inputs)).rejects.toThrow();
  inputs.authorization.leaf_index = "1";
  const compact = tree.registry.generateProof(2);
  inputs.authorization.registry_siblings = compact.siblings.map(String).concat(Array(32 - compact.siblings.length).fill("0"));
  await expect(new Noir(circuit).execute(inputs)).rejects.toThrow();
  inputs.authorization.registry_size = "2";
  const forged = await new Noir(circuit).execute(inputs);
  const publicSize = BigInt((forged.returnValue as { registry_size: string }).registry_size);
  expect(publicSize).toBe(2n);
  expect(publicSize).not.toBe(BigInt(tree.registry.size));
}, 30_000);

test("registry roots remain the raw LeanIMT roots", () => {
  const { tree } = fixture(3, 2);
  expect(registryRoot(tree.registry)).toBe(tree.registry.root!);
});
