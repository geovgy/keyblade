/// <reference types="bun" />
import { describe, test, expect } from "bun:test";
import { type CompiledCircuit } from "@noir-lang/noir_js";
import registry_set_circuit from "../circuits/main/registry_set/target/registry_set.json"
import { AccountKeystore, getRegistryNullifier, Registry } from "../src";
import { hexToBigInt, hexToBytes, pad, toBytes, toHex } from "viem";
import { formatSignature, SignerFromPrivateKey, SignerScheme } from "../src/signer";
import { Prover } from "../src/prover-og";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { IndexedMerkleTree } from "indexed-merkle-tree";

describe("registry set circuit", () => {
  test("generates and verifies a valid proof for registering a new keystore", async () => {
    const privateKey = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'
    const signer = new SignerFromPrivateKey({
      privateKey,
      scheme: SignerScheme.EDDSA_POSEIDON,
      role: pad('0x2103', { size: 32, dir: 'right' })
    })

    const chainId = 1n
    const account = new AccountKeystore(signer.signer.address, 1, [signer.signer])
    const registrationInfo = {
      chain_id: chainId,
      address: hexToBigInt(account.address),
      account_root: BigInt(account.root),
    }
    const messageHash = toHex(poseidon2Hash([
      registrationInfo.chain_id,
      registrationInfo.address,
      registrationInfo.account_root,
    ]))

    const signature = await signer.signMessage(messageHash)

    const timestamp = Math.floor(Date.now() / 1000)

    const inputs = {
      is_registering: true,
      enforce_permission: false,
      timestamp: timestamp,
      tree_number: 0,
      registry_root: "0",
      nullifier_root: "0",
      account_address: "0",
      sub_account_id: "0",
      new_account_root: account.root.toString(),
      old_sub_account_root: "0",
      chain_id: chainId.toString(),
      pub_key_x: [...toBytes(signer.publicKey[0])],
      pub_key_y: [...toBytes(signer.publicKey[1])],
      account_root: "0",
      signature: [...formatSignature(signature, 'bytes')].map(b => b),
      signer_scheme: SignerScheme.EDDSA_POSEIDON,
      signer_role: "0",
      signer_permission: {
        address: "0",
        chain_id: "0",
        start_time: 0,
        expiry_time: 0,
        keystore_root: "0",
      },
      account_index: "0",
      account_siblings: new Array(20).fill("0"),
      registry_index: "0",
      registry_siblings: new Array(32).fill("0"),
      nullifier_low_idx: "0",
      nullifier_low_value: "0",
      nullifier_next_idx: "0",
      nullifier_next_value: "0",
      nullifier_siblings: new Array(64).fill("0"),
      sub_registry_index: "0",
      sub_registry_siblings: new Array(32).fill("0"),
      sub_nullifier_low_idx: "0",
      sub_nullifier_low_value: "0",
      sub_nullifier_next_idx: "0",
      sub_nullifier_next_value: "0",
      sub_nullifier_siblings: new Array(64).fill("0"),
    }

    const prover = new Prover(registry_set_circuit as CompiledCircuit)
    console.time('prove')
    const proof = await prover.prove(inputs, { keccak: true })
    console.timeEnd('prove')
    expect(proof.publicInputs.length).toBeGreaterThan(0)

    console.time('verify')
    const verified = await prover.verify(proof, { keccak: true })
    console.timeEnd('verify')
    expect(verified).toBe(true)

  }, { timeout: 30_000 })

  test("generates and verifies a valid proof for updating a keystore", async () => {
    const privateKey = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'
    const signer = new SignerFromPrivateKey({
      privateKey,
      scheme: SignerScheme.EDDSA_POSEIDON,
      role: pad('0x2103', { size: 32, dir: 'right' })
    })

    const chainId = 1n
    const account = new AccountKeystore(signer.signer.address, 1, [signer.signer])
    const registry = new Registry(0, [{ address: account.address, root: BigInt(account.root) }])
    const nullifierTree = new IndexedMerkleTree(poseidon2Hash)

    const tree_number = 0n
    const address = hexToBigInt(account.address)
    const accountNullifierHash = poseidon2Hash([chainId, address, BigInt(account.root)])
    const dummy_nullifier_leaf = poseidon2Hash([tree_number, address, accountNullifierHash]);

    nullifierTree.insert(dummy_nullifier_leaf, dummy_nullifier_leaf)
    
    const accountProof = account.getMerkleProofOf(signer.signer.toKeystoreLeaf())
    const registryProof = registry.getMerkleProofOf({ address: account.address, root: BigInt(account.root) })
    
    const nullifierLeaf = getRegistryNullifier(account.address, BigInt(account.root), BigInt(registryProof.index), BigInt(registryProof.leaf))
    const nullifierProof = nullifierTree.generateExclusionProof(nullifierLeaf)
    
    const registrationInfo = {
      chain_id: chainId,
      address: hexToBigInt(account.address),
      account_root: BigInt(account.root),
    }
    const newAccountRoot = registrationInfo.account_root + 1n
    const messageHash = toHex(poseidon2Hash([
      registrationInfo.chain_id,
      registrationInfo.address,
      newAccountRoot,
      registrationInfo.account_root,
    ]))

    const signature = await signer.signMessage(messageHash)

    const timestamp = Math.floor(Date.now() / 1000)

    const inputs = {
      is_registering: false,
      enforce_permission: false,
      timestamp: timestamp,
      tree_number: tree_number.toString(),
      registry_root: registryProof.root,
      nullifier_root: nullifierProof!.root.toString(),
      account_address: account.address,
      sub_account_id: "0",
      new_account_root: newAccountRoot.toString(),
      old_sub_account_root: "0",
      chain_id: chainId.toString(),
      pub_key_x: [...toBytes(signer.publicKey[0])],
      pub_key_y: [...toBytes(signer.publicKey[1])],
      account_root: accountProof.root,
      signature: [...formatSignature(signature, 'bytes')].map(b => b),
      signer_scheme: SignerScheme.EDDSA_POSEIDON,
      signer_role: signer.signer.role,
      signer_permission: {
        address: "0",
        chain_id: "0",
        start_time: 0,
        expiry_time: 0,
        keystore_root: "0",
      },
      account_index: accountProof.index.toString(),
      account_siblings: accountProof.siblings.map(s => s.toString()),
      registry_index: registryProof.index.toString(),
      registry_siblings: registryProof.siblings.map(s => s.toString()),
      nullifier_low_idx: nullifierProof!.leafIdx,
      nullifier_low_value: nullifierProof!.leaf.value.toString(),
      nullifier_next_idx: nullifierProof!.leaf.nextIdx.toString(),
      nullifier_next_value: nullifierProof!.leaf.nextKey.toString(),
      nullifier_siblings: [...nullifierProof!.siblings.map(s => s.toString()), ...new Array(64 - nullifierProof!.siblings.length).fill("0")],
      sub_registry_index: "0",
      sub_registry_siblings: new Array(32).fill("0"),
      sub_nullifier_low_idx: "0",
      sub_nullifier_low_value: "0",
      sub_nullifier_next_idx: "0",
      sub_nullifier_next_value: "0",
      sub_nullifier_siblings: new Array(64).fill("0"),
    }

    const prover = new Prover(registry_set_circuit as CompiledCircuit)
    console.time('prove')
    const proof = await prover.prove(inputs, { keccak: true })
    console.timeEnd('prove')
    expect(proof.publicInputs.length).toBeGreaterThan(0)

    console.time('verify')
    const verified = await prover.verify(proof, { keccak: true })
    console.timeEnd('verify')
    expect(verified).toBe(true)

  }, { timeout: 30_000 })
})