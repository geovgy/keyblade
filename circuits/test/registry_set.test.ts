/// <reference types="bun" />
import { describe, test, expect } from "bun:test";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import compiledCircuit from "../circuits/main/registry_set/target/registry_set.json";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { IndexedMerkleTree } from "indexed-merkle-tree";
import { encodeAbiParameters, hexToBytes, keccak256, stringToHex } from "viem";
import {
  EPOCH, REGISTRY_DEPTH, SECRET, accountAddress, emptyInput, fieldHex,
  formatIMTProof, makeKeystore, nullifierKey, proveAndVerify, registryLeaf,
  signHash, updateNullifier, type Keystore,
} from "./helpers";

const circuit = compiledCircuit as CompiledCircuit;
const domain = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const chainId = 1n;
const typehash = keccak256(stringToHex(
  "AccountConfig(uint256 chainId,uint256 account,uint256 keystoreLeaf,uint256 nonce,uint256 previousTreeEpoch,uint256 previousLeafIndex,bool isRegistering)",
));

function configMessage(keystore: Keystore, nonce: bigint, isRegistering: boolean, previousIndex: bigint) {
  const structHash = keccak256(encodeAbiParameters(
    [
      { type: "bytes32" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" },
      { type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "bool" },
    ],
    [typehash, chainId, accountAddress(keystore), registryLeaf(keystore), nonce, EPOCH, previousIndex, isRegistering],
  ));
  return keccak256(`0x1901${domain.slice(2)}${structHash.slice(2)}`);
}

function nonceNullifier(keystore: Keystore, nonce: bigint) {
  return poseidon2Hash([SECRET, BigInt(keystore.eth_address), nonce]);
}

async function registrationInputs(nonce = 0n) {
  const keystore = makeKeystore();
  const nullifiers = new IndexedMerkleTree(poseidon2Hash);
  const previousNonce = nonceNullifier(keystore, 0n);
  nullifiers.insert(previousNonce, previousNonce);
  // The owner occupies the first leaf of a compact registry tree.
  const owner = {
    keystore,
    leaf_index: "0",
    registry_size: "1",
    registry_siblings: Array(REGISTRY_DEPTH).fill("0"),
    nullifier_proof: formatIMTProof(nullifiers.generateExclusionProof(nullifierKey(0n))!),
  };
  return {
    chain_id: chainId.toString(),
    auth_tree_epoch: EPOCH.toString(),
    previous_tree_epoch: EPOCH.toString(),
    auth_registry_root: registryLeaf(keystore).toString(),
    auth_nullifier_root: nullifiers.root.toString(),
    previous_registry_root: "0",
    previous_nullifier_root: "0",
    nonce_tree_epoch: EPOCH.toString(),
    nonce_registry_root: "123",
    nonce_nullifier_root: nullifiers.root.toString(),
    eip712_domain: [...hexToBytes(domain)],
    is_registering: true,
    new_keystore: keystore,
    nullifying_secret: SECRET.toString(),
    nonce: nonce.toString(),
    owner,
    previous: emptyInput(circuit, "previous"),
    previous_nonce_proof: formatIMTProof(nullifiers.generateProof(previousNonce)),
    signature: await signHash(configMessage(keystore, nonce, true, 0n)),
    auth_proof: emptyInput(circuit, "auth_proof"),
  };
}

async function updateInputs() {
  const inputs = await registrationInputs(1n);
  const target = makeKeystore();
  target.signer.address = "456";
  target.signer.is_owner = false;
  const ownerLeaf = registryLeaf(inputs.owner.keystore);
  const targetLeaf = registryLeaf(target);
  const nullifiers = new IndexedMerkleTree(poseidon2Hash);
  const previousNonce = nonceNullifier(target, 0n);
  nullifiers.insert(previousNonce, previousNonce);
  const root = poseidon2Hash([ownerLeaf, targetLeaf]).toString();
  return {
    ...inputs,
    is_registering: false,
    auth_registry_root: root,
    previous_registry_root: root,
    previous_nullifier_root: nullifiers.root.toString(),
    owner: {
      ...inputs.owner,
      registry_size: "2",
      registry_siblings: [targetLeaf.toString(), ...Array(REGISTRY_DEPTH - 1).fill("0")],
    },
    previous: {
      keystore: target,
      leaf_index: "1",
      registry_size: "2",
      registry_siblings: [ownerLeaf.toString(), ...Array(REGISTRY_DEPTH - 1).fill("0")],
      nullifier_proof: formatIMTProof(nullifiers.generateExclusionProof(nullifierKey(1n))!),
    },
    signature: await signHash(configMessage(inputs.new_keystore, 1n, false, 1n)),
  };
}

function expectedPublicInputs(inputs: Awaited<ReturnType<typeof registrationInputs>>, update: bigint) {
  return [
    chainId, EPOCH, EPOCH,
    poseidon2Hash([BigInt(inputs.auth_tree_epoch), BigInt(inputs.auth_registry_root), BigInt(inputs.auth_nullifier_root)]),
    poseidon2Hash([BigInt(inputs.previous_tree_epoch), BigInt(inputs.previous_registry_root), BigInt(inputs.previous_nullifier_root)]),
    poseidon2Hash([BigInt(inputs.nonce_tree_epoch), BigInt(inputs.nonce_registry_root), BigInt(inputs.nonce_nullifier_root)]),
    registryLeaf(inputs.new_keystore),
    nonceNullifier(inputs.new_keystore, BigInt(inputs.nonce)),
    update,
    BigInt(`0x${domain.slice(2, 34)}`), BigInt(`0x${domain.slice(34)}`),
  ].map(fieldHex);
}

describe("registry set circuit", () => {
  for (const nonce of [0n, 1n]) {
    test(`generates and verifies a valid registration proof with nonce ${nonce}`, async () => {
      const inputs = await registrationInputs(nonce);
      const proof = await proveAndVerify(circuit, inputs);
      const registrationNullifier = poseidon2Hash([
        SECRET, poseidon2Hash([BigInt(inputs.new_keystore.eth_address), nonce]), 0n,
      ]);
      expect(proof.publicInputs).toEqual(expectedPublicInputs(inputs, registrationNullifier));
    }, { timeout: 600_000 });
  }

  test("updates a keystore and nullifies the target leaf rather than the owner leaf", async () => {
    const inputs = await updateInputs();
    const proof = await proveAndVerify(circuit, inputs);
    expect(proof.publicInputs).toEqual(expectedPublicInputs(inputs, updateNullifier(1n)));
    expect(proof.publicInputs[8]).not.toBe(fieldHex(updateNullifier(0n)));
  }, { timeout: 600_000 });

  test("rejects changes to a signed keystore", async () => {
    const inputs = await registrationInputs();
    inputs.new_keystore.signer.address = "456";
    await expect(new Noir(circuit).execute(inputs)).rejects.toThrow();
  });

  test("rejects changes to a signed permission hash", async () => {
    const inputs = await registrationInputs();
    inputs.new_keystore.signer.permission_hash = "1";
    await expect(new Noir(circuit).execute(inputs)).rejects.toThrow();
  });

  test("rejects an update without the previous nonce", async () => {
    const inputs = await updateInputs();
    inputs.previous_nonce_proof.leafKey = "0";
    await expect(new Noir(circuit).execute(inputs)).rejects.toThrow("previous nonce key mismatch");
  });
});
