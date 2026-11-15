/// <reference types="bun" />
import { describe, test, expect } from "bun:test";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import compiledCircuit from "../circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { IndexedMerkleTree } from "indexed-merkle-tree";
import { hexToBytes } from "viem";
import {
  EPOCH, REGISTRY_DEPTH, SECRET, accountAddress, emptyInput, fieldHex,
  formatIMTProof, makeKeystore, nullifierKey, proveAndVerify, registryLeaf, signHash,
} from "./helpers";

const circuit = compiledCircuit as CompiledCircuit;
// Keep all 256 bits: the circuit exposes two 128-bit halves of the message.
const messageHash = "0x9d447d956f18f06efc4e1fa2b715e6a46fe680d3d35e1ebe90b9d56ad1eddca1";
const messageHi = BigInt(`0x${messageHash.slice(2, 34)}`);
const messageLo = BigInt(`0x${messageHash.slice(34)}`);

async function authorizationInputs(blinding = 0n) {
  const keystore = makeKeystore();
  const nullifiers = new IndexedMerkleTree(poseidon2Hash);
  // Exercise exclusion paths in a populated tree, including an odd leaf count.
  for (const index of [1n, 3n]) {
    const key = nullifierKey(index);
    nullifiers.insert(key, key);
  }
  return {
    auth_tree_epoch: EPOCH.toString(),
    auth_registry_root: registryLeaf(keystore).toString(),
    auth_nullifier_root: nullifiers.root.toString(),
    hashed_message: [...hexToBytes(messageHash)],
    blinding: blinding.toString(),
    nullifying_secret: SECRET.toString(),
    authorization: {
      keystore,
      leaf_index: "0",
      registry_size: "1",
      registry_siblings: Array(REGISTRY_DEPTH).fill("0"),
      nullifier_proof: formatIMTProof(nullifiers.generateExclusionProof(nullifierKey(0n))!),
    },
    signature: await signHash(messageHash),
    auth_proof: emptyInput(circuit, "auth_proof"),
  };
}

describe("stealth account with role signature circuit", () => {
  for (const blinding of [0n, 1234567890n]) {
    test(`generates and verifies a valid proof ${blinding === 0n ? "without" : "with"} blinding`, async () => {
      const inputs = await authorizationInputs(blinding);
      const proof = await proveAndVerify(circuit, inputs);
      const account = accountAddress(inputs.authorization.keystore);
      expect(proof.publicInputs).toEqual([
        poseidon2Hash([BigInt(inputs.auth_tree_epoch), BigInt(inputs.auth_registry_root), BigInt(inputs.auth_nullifier_root)]),
        blinding === 0n ? account : poseidon2Hash([account, blinding]),
        poseidon2Hash([SECRET, account, blinding, messageHi, messageLo]),
        1n,
        BigInt(inputs.authorization.keystore.signer.permission_hash),
        messageHi,
        messageLo,
        BigInt(inputs.authorization.registry_size),
      ].map(fieldHex));
    }, { timeout: 600_000 });
  }

  test("rejects a nullifying secret that does not belong to the keystore", async () => {
    const inputs = await authorizationInputs();
    inputs.nullifying_secret = (SECRET + 1n).toString();
    await expect(new Noir(circuit).execute(inputs)).rejects.toThrow("nullifying secret does not match keystore");
  });

  test("cannot change the permission hash committed in the registry leaf", async () => {
    const inputs = await authorizationInputs();
    inputs.authorization.keystore.signer.permission_hash = "1";
    await expect(new Noir(circuit).execute(inputs)).rejects.toThrow();
  });

  test("private epoch is committed in the roots hash", async () => {
    const inputs = await authorizationInputs();
    const first = await new Noir(circuit).execute(inputs);
    inputs.auth_tree_epoch = (EPOCH + 1n).toString();
    const second = await new Noir(circuit).execute(inputs);
    const firstHash = (first.returnValue as { auth_roots_hash: string }).auth_roots_hash;
    const secondHash = (second.returnValue as { auth_roots_hash: string }).auth_roots_hash;
    expect(BigInt(firstHash)).toBe(poseidon2Hash([
      EPOCH, BigInt(inputs.auth_registry_root), BigInt(inputs.auth_nullifier_root),
    ]));
    expect(BigInt(secondHash)).not.toBe(BigInt(firstHash));
  });

  test("changing private epoch cannot bypass a nullified leaf", async () => {
    const inputs = await authorizationInputs();
    const nullifiers = new IndexedMerkleTree(poseidon2Hash);
    const key = nullifierKey(0n);
    nullifiers.insert(key, key);
    inputs.auth_nullifier_root = nullifiers.root.toString();
    inputs.authorization.nullifier_proof = formatIMTProof(nullifiers.generateExclusionProof(nullifierKey(1n))!);
    for (const epoch of [EPOCH, EPOCH + 1n]) {
      inputs.auth_tree_epoch = epoch.toString();
      await expect(new Noir(circuit).execute(inputs)).rejects.toThrow();
    }
  });
});
