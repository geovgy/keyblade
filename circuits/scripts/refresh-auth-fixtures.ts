import { readFile, writeFile } from "node:fs/promises";
import { IndexedMerkleTree } from "indexed-merkle-tree";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { hexToBytes, toHex } from "viem";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import artifact from "../circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json";
import { Prover } from "../src/prover";
import { emptyInput, formatIMTProof, makeKeystore, nullifierKey, registryLeaf, signHash } from "../test/helpers";

// Preserve fixed contract-test accounts, permissions and UserOperation digests
// while refreshing their proofs after changing the outer circuit VK.
const prover = new Prover("stealth_account_w_role_signature");
try {
  for (const name of ["owner", "blinded-owner", "signer", "userop", "restricted-userop"]) {
    const file = new URL(`../../contracts/test/fixtures/auth/${name}.json`, import.meta.url);
    const fixture = JSON.parse(await readFile(file, "utf8"));
    const keystore = makeKeystore();
    keystore.signer.is_owner = fixture.isOwner;
    keystore.signer.permission_hash = BigInt(fixture.permissionHash).toString();
    if (registryLeaf(keystore) !== BigInt(fixture.registryLeaf)) throw new Error(`Fixture leaf changed: ${name}`);
    const tree = new IndexedMerkleTree(poseidon2Hash);
    tree.insert(101n, 101n); tree.insert(201n, 201n);
    if (tree.root !== BigInt(fixture.nullifierRoot)) throw new Error(`Fixture tree changed: ${name}`);
    console.log(`Refreshing ${name} proof`);
    const proof = await prover.prove({
      auth_tree_epoch: String(fixture.treeEpoch), auth_registry_root: String(registryLeaf(keystore)),
      auth_nullifier_root: String(tree.root), hashed_message: [...hexToBytes(fixture.messageHash)],
      blinding: name === "blinded-owner" ? "1234567890" : "0", nullifying_secret: "42",
      authorization: {
        keystore, leaf_index: "0", registry_size: "1", registry_siblings: Array(32).fill("0"),
        nullifier_proof: formatIMTProof(tree.generateExclusionProof(nullifierKey(0n))!),
      },
      signature: await signHash(fixture.messageHash), auth_proof: emptyInput(artifact as CompiledCircuit, "auth_proof"),
    });
    if (!(await prover.verify(proof)) || proof.publicInputs.length !== 8 ||
        [fixture.rootsHash, fixture.account, fixture.nullifier].some((value, i) => BigInt(value) !== BigInt(proof.publicInputs[i])))
      throw new Error(`Fixture public inputs changed: ${name}`);
    fixture.proof = toHex(proof.proof);
    await writeFile(file, JSON.stringify(fixture, null, 2) + "\n");
  }
} finally {
  await prover.destroy();
}
