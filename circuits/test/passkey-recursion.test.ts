import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { IndexedMerkleTree } from "indexed-merkle-tree";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { hexToBytes, toHex } from "viem";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import outerArtifact from "../circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json";
import { PASSKEY_VK_HASH } from "../../app/src/lib/passkey";
import { Prover } from "../src/prover";
import { emptyInput, fieldHex, formatIMTProof, makeKeystore, nullifierKey, registryLeaf } from "./helpers";
import { PASSKEY_MESSAGE, passkeyFixture } from "./passkey-fixture";

test("a genuine passkey proof authorizes its registered signer through recursive ZK Honk", async () => {
  const inner = new Prover("passkey_auth");
  const outer = new Prover("stealth_account_w_role_signature");
  try {
    const { inputs } = passkeyFixture({ extraClientData: true });
    console.log("Proving passkey assertion…");
    const proof = await inner.prove(inputs);
    expect(await inner.verify(proof)).toBe(true);
    expect(proof.publicInputs).toEqual([inputs.message_hi, inputs.message_lo, inputs.signer_address].map(fieldHex));
    const recursive = await inner.recursiveProof(proof);
    expect(recursive.vk_hash).toBe(PASSKEY_VK_HASH);
    await inner.destroy();

    const keystore = makeKeystore();
    keystore.signer.address = inputs.signer_address;
    keystore.signer.ecdsa_enabled = false;
    keystore.signer.auth_proof_vk_hash = BigInt(recursive.vk_hash).toString();
    const nullifiers = new IndexedMerkleTree(poseidon2Hash);
    nullifiers.insert(101n, 101n);
    nullifiers.insert(201n, 201n);
    const outerInputs = {
      auth_tree_epoch: "0", auth_registry_root: registryLeaf(keystore).toString(),
      auth_nullifier_root: nullifiers.root.toString(), hashed_message: [...hexToBytes(PASSKEY_MESSAGE)],
      blinding: "0", nullifying_secret: "42",
      authorization: {
        keystore, leaf_index: "0", registry_size: "1", registry_siblings: Array(32).fill("0"),
        nullifier_proof: formatIMTProof(nullifiers.generateExclusionProof(nullifierKey(0n))!),
      },
      signature: emptyInput(outerArtifact as CompiledCircuit, "signature"),
      auth_proof: { _is_some: true, _value: recursive },
    };
    console.log("Proving recursive keystore authorization…");
    const auth = await outer.prove(outerInputs);
    expect(await outer.verify(auth)).toBe(true);
    if (process.env.UPDATE_AUTH_FIXTURES) {
      await writeFile(new URL("../../contracts/test/fixtures/auth/passkey-owner.json", import.meta.url), JSON.stringify({
        treeEpoch: 0, registryLeaf: fieldHex(registryLeaf(keystore)), nullifierRoot: fieldHex(nullifiers.root),
        rootsHash: auth.publicInputs[0], account: auth.publicInputs[1], nullifier: auth.publicInputs[2],
        isOwner: true, permissionHash: fieldHex(0), permission: "0x", messageHash: PASSKEY_MESSAGE,
        proof: toHex(auth.proof),
      }, null, 2) + "\n");
    }

    // The circuit-wide VK is shared by every passkey. Reusing one credential's
    // valid proof for a different registered credential must fail in recursion.
    const otherAddress = passkeyFixture({ scalar: 2 }).inputs.signer_address;
    outerInputs.authorization.keystore.signer.address = otherAddress;
    outerInputs.auth_registry_root = registryLeaf(outerInputs.authorization.keystore).toString();
    console.log("Checking recursive signer substitution rejection…");
    let invalid;
    try { invalid = await outer.prove(outerInputs); }
    catch (error) {
      expect(String(error)).toContain("Failed to verify the generated proof!");
      console.log("Recursive verifier rejected signer substitution:", String(error));
      return;
    }
    expect(await outer.verify(invalid)).toBe(false);
  } finally {
    await inner.destroy();
    await outer.destroy();
  }
}, 600_000);
