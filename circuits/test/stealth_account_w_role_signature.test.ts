/// <reference types="bun" />
import { describe, test, expect, beforeAll } from "bun:test";
import { type CompiledCircuit } from "@noir-lang/noir_js";
import stealth_account_w_role_signature_circuit from "../circuits/main/stealth_account_w_role_signature/target/stealth_account_w_role_signature.json"
import { AccountKeystore, getRegistryLeaf, getStealthAccount, Registry, RegistryNullifierTree } from "../src";
import { hexToBytes, pad, toBytes, toHex } from "viem";
import { formatEcdsaSignature, SignerFromPrivateKey, SignerScheme } from "../src/signer";
import { SNARK_SCALAR_FIELD } from "../src/utils/constants";
import { Prover } from "../src/prover-og";
import { poseidon2Hash } from "@zkpassport/poseidon2";

// Note:
// Please ensure you are using the correct versions for nargo and the proving backend.
// CLI versions:
// nargo: 1.0.0-beta.1
// noirc: 1.0.0-beta.1+03b58fa2dfcc8acc8cf5198b1b23b55676fbdb02
// bb: 0.66.0
// NPM dependencies:
// - @aztec/bb.js@0.67.0
// - @noir-lang/noir_js@1.0.0-beta.1

const address = '0x8b7467AF8A6AAba2FBD254B043aFefD44195Fa9f'
const messageHash = toHex(BigInt('0x9d447d956f18f06efc4e1fa2b715e6a46fe680d3d35e1ebe90b9d56ad1eddca1') % SNARK_SCALAR_FIELD, { size: 32 })

describe("stealth account with role signature circuit", () => {
  const signer = new SignerFromPrivateKey({
    privateKey: '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
    scheme: SignerScheme.ECDSA_SECP256K1,
    role: pad('0x21030169420', { size: 32, dir: 'right' })
  })
  const chainId = 1
  const account = new AccountKeystore(address, chainId, [signer.signer])
  const registry = new Registry(0, [{ address: account.address, root: BigInt(account.root) }])
  const nullifierTree = new RegistryNullifierTree()

  beforeAll(() => {
    const registryProof = registry.getMerkleProofOf({ address: account.address, root: BigInt(account.root) })
    nullifierTree.addNullifier({
      accountAddress: account.address,
      accountRoot: BigInt(account.root),
      registryIndex: BigInt(registryProof.index + 1),
      registryLeaf: getRegistryLeaf(account.address, BigInt(account.root))
    })
  
    // TODO: More testing on this
    // Note - When this nullifier is added, the proof is invalid
    // and unable to calculate correct root.
  
    // nullifierTree.addNullifier({
    //   accountAddress: signer.signer.address,
    //   registryIndex: BigInt(registryProof.index + 1987),
    //   registryLeaf: getRegistryLeaf(signer.signer.address, BigInt(account.root))
    // })
  
    nullifierTree.addNullifier({
      accountAddress: signer.signer.address,
      accountRoot: BigInt(account.root),
      registryIndex: BigInt(registryProof.index + 3),
      registryLeaf: getRegistryLeaf(signer.signer.address, BigInt(account.root))
    })
  
    nullifierTree.addNullifier({
      accountAddress: account.address,
      accountRoot: BigInt(account.root),
      registryIndex: BigInt(registryProof.index + 1969),
      registryLeaf: getRegistryLeaf(account.address, BigInt(account.root))
    })
  })

  test("generates and verifies a valid proof without blinding", async () => {
    const blinding = 0n
    const signature = await signer.signMessage(messageHash)
    const formattedSignature = formatEcdsaSignature(signature, 'bytes') as Uint8Array
    const accountProof = account.getMerkleProofOf(signer.signer.toKeystoreLeaf())
    const registryProof = registry.getMerkleProofOf({ address: account.address, root: BigInt(account.root) })
    
    const nullifierProof = nullifierTree.getNullifierProof({
      accountAddress: account.address,
      accountRoot: BigInt(account.root),
      registryIndex: BigInt(registryProof.index),
      registryLeaf: getRegistryLeaf(account.address, BigInt(account.root))
    })

    const inputs = {
      enforce_permission: true,
      auth_registry_root: registryProof.root.toString(),
      auth_nullifier_root: nullifierProof!.root.toString(),
      hashed_message: [...hexToBytes(messageHash)],
      blinding: blinding.toString(),
      chain_id: chainId,
      address,
      admin: {
        _is_some: false,
        _value: {
          id: "0",
          origin_address: "0",
        },
      },
      pub_key_x: [...toBytes(signer.publicKey[0]!, { size: 32 })],
      pub_key_y: [...toBytes(signer.publicKey[1]!, { size: 32 })],
      signature: [...formattedSignature].map(b => b),
      signer_scheme: signer.signer.scheme,
      signer_role: signer.signer.role,
      account_root: account.root.toString(),
      auth_account_root: account.root.toString(),
      auth_account_index: (isNaN(accountProof.index) ? 0 : accountProof.index).toString(),
      auth_account_siblings: accountProof.siblings.map(s => s.toString()),
      auth_registry_index: (isNaN(registryProof.index) ? 0 : registryProof.index).toString(),
      auth_registry_siblings: registryProof.siblings.map(s => s.toString()),
      auth_nullifier_low_idx: nullifierProof!.leafIdx,
      auth_nullifier_low_value: nullifierProof!.leaf.value.toString(),
      auth_nullifier_next_idx: nullifierProof!.leaf.nextIdx.toString(),
      auth_nullifier_next_value: nullifierProof!.leaf.nextKey.toString(),
      auth_nullifier_siblings: [...nullifierProof!.siblings.map(s => s.toString()), ...new Array(64 - nullifierProof!.siblings.length).fill("0")],
      registry_root: "0",
      registry_index: "0",
      registry_siblings: new Array(32).fill("0"),
    }

    const prover = new Prover(stealth_account_w_role_signature_circuit as CompiledCircuit)
    console.time('prove')
    const proof = await prover.prove(inputs, { keccak: true })
    console.timeEnd('prove')
    expect(proof.publicInputs.length).toBeGreaterThan(0)

    // Assert account address is not blinded
    expect(proof.publicInputs[4]).toBe(toHex(BigInt(account.address), { size: 32 }))
    // Assert signature nullifier is not blinded
    expect(proof.publicInputs[5]).toBe(toHex(poseidon2Hash([BigInt(account.address), 0n, BigInt(account.address), BigInt(messageHash), poseidon2Hash([...formattedSignature].map(b => BigInt(b)))]), { size: 32 }))

    console.time('verify')
    const verified = await prover.verify(proof, { keccak: true })
    console.timeEnd('verify')
    expect(verified).toBe(true)
  }, { timeout: 30_000 })

  test("generates and verifies a valid proof with blinding", async () => {
    const blinding = 1234567890n
    const signature = await signer.signMessage(messageHash)
    const formattedSignature = formatEcdsaSignature(signature, 'bytes') as Uint8Array
    const accountProof = account.getMerkleProofOf(signer.signer.toKeystoreLeaf())
    const registryProof = registry.getMerkleProofOf({ address: account.address, root: BigInt(account.root) })
    
    const nullifierProof = nullifierTree.getNullifierProof({
      accountAddress: account.address,
      accountRoot: BigInt(account.root),
      registryIndex: BigInt(registryProof.index),
      registryLeaf: getRegistryLeaf(account.address, BigInt(account.root))
    })

    const inputs = {
      enforce_permission: true,
      auth_registry_root: registryProof.root.toString(),
      auth_nullifier_root: nullifierProof!.root.toString(),
      hashed_message: [...hexToBytes(messageHash)],
      blinding: blinding.toString(),
      chain_id: chainId,
      address,
      admin: {
        _is_some: false,
        _value: {
          id: "0",
          origin_address: "0",
        },
      },
      pub_key_x: [...toBytes(signer.publicKey[0]!, { size: 32 })],
      pub_key_y: [...toBytes(signer.publicKey[1]!, { size: 32 })],
      signature: [...formattedSignature].map(b => b),
      signer_scheme: signer.signer.scheme,
      signer_role: signer.signer.role,
      account_root: account.root.toString(),
      auth_account_root: account.root.toString(),
      auth_account_index: (isNaN(accountProof.index) ? 0 : accountProof.index).toString(),
      auth_account_siblings: accountProof.siblings.map(s => s.toString()),
      auth_registry_index: (isNaN(registryProof.index) ? 0 : registryProof.index).toString(),
      auth_registry_siblings: registryProof.siblings.map(s => s.toString()),
      auth_nullifier_low_idx: nullifierProof!.leafIdx,
      auth_nullifier_low_value: nullifierProof!.leaf.value.toString(),
      auth_nullifier_next_idx: nullifierProof!.leaf.nextIdx.toString(),
      auth_nullifier_next_value: nullifierProof!.leaf.nextKey.toString(),
      auth_nullifier_siblings: [...nullifierProof!.siblings.map(s => s.toString()), ...new Array(64 - nullifierProof!.siblings.length).fill("0")],
      registry_root: "0",
      registry_index: "0",
      registry_siblings: new Array(32).fill("0"),
    }

    const prover = new Prover(stealth_account_w_role_signature_circuit as CompiledCircuit)
    console.time('prove')
    const proof = await prover.prove(inputs, { keccak: true })
    console.timeEnd('prove')
    expect(proof.publicInputs.length).toBeGreaterThan(0)

    // Assert account address is blinded
    expect(proof.publicInputs[4]).toBe(toHex(getStealthAccount(BigInt(chainId), blinding, address), { size: 32 }))
    // Assert signature nullifier is blinded
    expect(proof.publicInputs[5]).toBe(toHex(poseidon2Hash([BigInt(account.address), blinding, BigInt(account.address), BigInt(messageHash), poseidon2Hash([...formattedSignature].map(b => BigInt(b)))]), { size: 32 }))

    console.time('verify')
    const verified = await prover.verify(proof, { keccak: true })
    console.timeEnd('verify')
    expect(verified).toBe(true)
  }, { timeout: 30_000 })
})
