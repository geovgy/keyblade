import { expect, test } from "bun:test";
import { LeanIMT } from "@zk-kit/lean-imt";
import {
  hash,
  registryLeaf,
  updateNullifier,
  type Keystore,
  type KeystoreLeafRecord,
} from "../src/lib/keystore";
import { RegistryState } from "../src/lib/registry";

// Exact traversal from shared/merkle.nr: zero siblings consume no index bit.
function circuitRoot(leaf: bigint, index: number, siblings: bigint[]) {
  let value = leaf;
  for (const sibling of siblings)
    if (sibling !== 0n) {
      value = index & 1 ? hash([sibling, value]) : hash([value, sibling]);
      index >>>= 1;
    }
  if (index !== 0) throw new Error("Merkle leaf index exceeds path depth");
  return value;
}

test("raw index 2 at size 3 cannot be replaced by compressed index 1", () => {
  const tree = new LeanIMT<bigint>((a, b) => hash([a, b]), [11n, 22n, 33n]);
  const proof = tree.generateProof(2);
  expect(proof.index).toBe(1);
  expect(circuitRoot(33n, proof.index, proof.siblings)).toBe(tree.root);
  expect(() => circuitRoot(33n, 2, proof.siblings)).toThrow("path depth");
  expect(updateNullifier("42", String(proof.index))).toBe(
    updateNullifier("42", "1"),
  );
  expect(updateNullifier("42", String(proof.index))).not.toBe(
    updateNullifier("42", "2"),
  );
  tree.insert(44n);
  const next = tree.generateProof(2);
  expect(next.index).toBe(2);
  expect(circuitRoot(33n, 2, next.siblings)).toBe(tree.root);
  expect(updateNullifier("42", String(next.index))).not.toBe(
    updateNullifier("42", String(proof.index)),
  );
});

test("app preserves event index and rejects unsupported odd path across epochs", () => {
  const state = new RegistryState();
  const keystore: Keystore = {
    eth_address: "1",
    nullifying_public_key: String(hash([42n])),
    signer: {
      address: "1",
      is_owner: true,
      ecdsa_enabled: true,
      auth_proof_vk_hash: "0",
      permission_hash: "0",
    },
  };
  const leaf = registryLeaf(keystore);
  for (const epoch of [0n, 1n])
    for (let i = 0n; i < 3n; i++)
      state.apply({
        epoch,
        registryIndex: i,
        registryLeaf: i === 2n ? leaf : 100n + i,
        previousTreeEpoch: epoch,
        nonceNullifier: 1000n + epoch * 10n + i,
        updateNullifier: 2000n + epoch * 10n + i,
      });
  const record: KeystoreLeafRecord = {
    keystore,
    epoch: "1",
    leafIndex: "2",
    nonce: "0",
    registryLeaf: String(leaf),
  };
  expect(() => state.witness(record, "42")).toThrow("compressed path index");
  expect(record.leafIndex).toBe("2");
  state.apply({
    epoch: 1n,
    registryIndex: 3n,
    registryLeaf: 44n,
    previousTreeEpoch: 1n,
    nonceNullifier: 1013n,
    updateNullifier: 2013n,
  });
  expect(state.witness(record, "42").leaf_index).toBe("2");
  expect(() => state.witness({ ...record, epoch: "0" }, "42")).toThrow(
    "compressed path index",
  );
});

test("genuine current Noir witness accepts compressed identity but rejects physical identity", async () => {
  const { Noir } = await import("@noir-lang/noir_js");
  const { IndexedMerkleTree } = await import("indexed-merkle-tree");
  const { hexToBytes } = await import("viem");
  const { emptyInput, makeKeystore, signHash, formatIMTProof } =
    await import("../../circuits/test/helpers");
  const artifact = (
    await import("../../circuits/circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json")
  ).default;
  const circuit = artifact as import("@noir-lang/noir_js").CompiledCircuit;
  const keystore = makeKeystore();
  const tree = new LeanIMT<bigint>(
    (a, b) => hash([a, b]),
    [11n, 22n, registryLeaf(keystore)],
  );
  const proof = tree.generateProof(2);
  const nullifiers = new IndexedMerkleTree(hash);
  // Physical leaf 2 is revoked. The compressed-index witness checks another key.
  const revoked = updateNullifier("42", "2");
  nullifiers.insert(revoked, revoked);
  const digest = `0x${"ab".repeat(32)}` as const;
  const inputs = {
    auth_tree_epoch: "0",
    auth_registry_root: String(tree.root),
    auth_nullifier_root: String(nullifiers.root),
    hashed_message: [...hexToBytes(digest)],
    blinding: "0",
    nullifying_secret: "42",
    authorization: {
      keystore,
      leaf_index: "1",
      registry_siblings: proof.siblings
        .map(String)
        .concat(Array(32 - proof.siblings.length).fill("0")),
      nullifier_proof: formatIMTProof(
        nullifiers.generateExclusionProof(updateNullifier("42", "1"))!,
      ),
    },
    signature: await signHash(digest),
    auth_proof: emptyInput(circuit, "auth_proof"),
  };
  await new Noir(circuit).execute(inputs);
  inputs.authorization.leaf_index = "2";
  await expect(new Noir(circuit).execute(inputs)).rejects.toThrow();
}, 30_000);
