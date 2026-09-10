/// <reference types="bun" />
import { describe, test, expect } from "bun:test";
import { type CompiledCircuit } from "@noir-lang/noir_js";
import registry_set_circuit from "../circuits/main/registry_set/target/registry_set.json"
import { AccountKeystore, getAccount, getAccountConfigMessage, getRegistryNullifier, Registry } from "../src";
import { hexToBigInt, pad, toBytes, toHex } from "viem";
import { formatEcdsaSignature, SignerFromPrivateKey, SignerScheme } from "../src/signer";
import { Prover } from "../src/prover-og";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { IndexedMerkleTree } from "indexed-merkle-tree";

const eip712Domain = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'

describe("registry set circuit", () => {
  test("generates and verifies a valid proof for registering a new keystore", async () => {
    const privateKey = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'
    const signer = new SignerFromPrivateKey({
      privateKey,
      scheme: SignerScheme.ECDSA_SECP256K1,
      role: pad('0x2103', { size: 32, dir: 'right' })
    })

    const chainId = 1n
    const id = 0n
    const admin = 0n
    const account = new AccountKeystore(signer.signer.address, 1, [signer.signer])
    const accountAddress = getAccount(chainId, id, signer.signer.address, admin)
    const messageHash = getAccountConfigMessage(eip712Domain, accountAddress, BigInt(account.root))
    const signature = await signer.signMessage(messageHash)

    const timestamp = Math.floor(Date.now() / 1000)

    const inputs = {
      eip712_domain: [...toBytes(eip712Domain)],
      is_registering: true,
      is_admin: false,
      enforce_permission: false,
      timestamp: timestamp,
      chain_id: chainId.toString(),
      tree_number: 0,
      auth_registry_root: "0",
      auth_nullifier_root: "0",
      old_registry_root: "0",
      old_nullifier_root: "0",
      id: id.toString(),
      account: accountAddress.toString(),
      eth_address: signer.signer.address,
      admin: admin.toString(),
      new_account_root: account.root.toString(),
      old_account_root: "0",
      pub_key_x: [...toBytes(signer.publicKey[0]!, { size: 32 })],
      pub_key_y: [...toBytes(signer.publicKey[1]!, { size: 32 })],
      signature: [...formatEcdsaSignature(signature, 'bytes')].map(b => b),
      signer_scheme: SignerScheme.ECDSA_SECP256K1,
      signer_role: signer.signer.role,
      signer_permission: {
        address: "0",
        chain_id: "0",
        valid_until: 0,
        keystore_root: "0",
      },
      auth_account_root: "0",
      auth_account_index: "0",
      auth_account_siblings: new Array(20).fill("0"),
      auth_registry_index: "0",
      auth_registry_siblings: new Array(32).fill("0"),
      auth_nullifier_low_idx: "0",
      auth_nullifier_low_value: "0",
      auth_nullifier_next_idx: "0",
      auth_nullifier_next_value: "0",
      auth_nullifier_siblings: new Array(64).fill("0"),
      old_registry_index: "0",
      old_registry_siblings: new Array(32).fill("0"),
      old_nullifier_low_idx: "0",
      old_nullifier_low_value: "0",
      old_nullifier_next_idx: "0",
      old_nullifier_next_value: "0",
      old_nullifier_siblings: new Array(64).fill("0"),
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
      scheme: SignerScheme.ECDSA_SECP256K1,
      role: pad('0x2103', { size: 32, dir: 'right' })
    })

    const chainId = 1n
    const id = 0n
    const admin = 0n
    const account = new AccountKeystore(signer.signer.address, 1, [signer.signer])
    const accountAddress = toHex(getAccount(chainId, id, signer.signer.address, admin))
    const registry = new Registry(0, [{ address: accountAddress, root: BigInt(account.root) }])
    const nullifierTree = new IndexedMerkleTree(poseidon2Hash)

    const tree_number = 0n
    const address = hexToBigInt(accountAddress)
    const accountNullifierHash = poseidon2Hash([chainId, address, BigInt(account.root)])
    const dummy_nullifier_leaf = poseidon2Hash([tree_number, address, accountNullifierHash]);

    nullifierTree.insert(dummy_nullifier_leaf, dummy_nullifier_leaf)
    
    const accountProof = account.getMerkleProofOf(signer.signer.toKeystoreLeaf())
    const registryProof = registry.getMerkleProofOf({ address: accountAddress, root: BigInt(account.root) })
    
    const nullifierLeaf = getRegistryNullifier(accountAddress, BigInt(account.root), BigInt(registryProof.index), BigInt(registryProof.leaf))
    const nullifierProof = nullifierTree.generateExclusionProof(nullifierLeaf)
    
    const newAccountRoot = BigInt(account.root) + 1n
    const messageHash = getAccountConfigMessage(eip712Domain, BigInt(accountAddress), newAccountRoot)
    const signature = await signer.signMessage(messageHash)

    const timestamp = Math.floor(Date.now() / 1000)

    const inputs = {
      eip712_domain: [...toBytes(eip712Domain)],
      is_registering: false,
      is_admin: false,
      enforce_permission: false,
      timestamp: timestamp,
      chain_id: chainId.toString(),
      tree_number: tree_number.toString(),
      auth_registry_root: registryProof.root,
      auth_nullifier_root: nullifierProof!.root.toString(),
      old_registry_root: registryProof.root,
      old_nullifier_root: nullifierProof!.root.toString(),
      id: id.toString(),
      account: accountAddress,
      eth_address: signer.signer.address,
      admin: admin.toString(),
      new_account_root: newAccountRoot.toString(),
      old_account_root: account.root,
      pub_key_x: [...toBytes(signer.publicKey[0]!, { size: 32 })],
      pub_key_y: [...toBytes(signer.publicKey[1]!, { size: 32 })],
      signature: [...formatEcdsaSignature(signature, 'bytes')].map(b => b),
      signer_scheme: SignerScheme.ECDSA_SECP256K1,
      signer_role: signer.signer.role,
      signer_permission: {
        address: "0",
        chain_id: "0",
        valid_until: 0,
        keystore_root: "0",
      },
      auth_account_root: accountProof.root,
      auth_account_index: accountProof.index.toString(),
      auth_account_siblings: accountProof.siblings.map(s => s.toString()),
      auth_registry_index: registryProof.index.toString(),
      auth_registry_siblings: registryProof.siblings.map(s => s.toString()),
      auth_nullifier_low_idx: nullifierProof!.leafIdx,
      auth_nullifier_low_value: nullifierProof!.leaf.value.toString(),
      auth_nullifier_next_idx: nullifierProof!.leaf.nextIdx.toString(),
      auth_nullifier_next_value: nullifierProof!.leaf.nextKey.toString(),
      auth_nullifier_siblings: [...nullifierProof!.siblings.map(s => s.toString()), ...new Array(64 - nullifierProof!.siblings.length).fill("0")],
      old_registry_index: registryProof.index.toString(),
      old_registry_siblings: registryProof.siblings.map(s => s.toString()),
      old_nullifier_low_idx: nullifierProof!.leafIdx,
      old_nullifier_low_value: nullifierProof!.leaf.value.toString(),
      old_nullifier_next_idx: nullifierProof!.leaf.nextIdx.toString(),
      old_nullifier_next_value: nullifierProof!.leaf.nextKey.toString(),
      old_nullifier_siblings: [...nullifierProof!.siblings.map(s => s.toString()), ...new Array(64 - nullifierProof!.siblings.length).fill("0")],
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
