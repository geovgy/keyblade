import { expect } from "bun:test";
import { Barretenberg, UltraHonkBackend } from "@aztec-foundation/bb.js";
import { Noir, type CompiledCircuit, type InputMap } from "@noir-lang/noir_js";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { type IMTProof } from "indexed-merkle-tree";
import { hexToBytes, toHex, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

export const REGISTRY_DEPTH = 32;
export const NULLIFIER_DEPTH = 64;
export const SECRET = 42n;
export const EPOCH = 7n;
export const signingAccount = privateKeyToAccount(
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
);

export type Keystore = {
  eth_address: string;
  nullifying_public_key: string;
  signer: {
    address: string;
    is_owner: boolean;
    ecdsa_enabled: boolean;
    auth_proof_vk_hash: string;
    permission_hash: string;
  };
};

export function makeKeystore(): Keystore {
  return {
    eth_address: signingAccount.address,
    nullifying_public_key: poseidon2Hash([SECRET]).toString(),
    signer: {
      address: signingAccount.address,
      is_owner: true,
      ecdsa_enabled: true,
      auth_proof_vk_hash: "22",
      permission_hash: "0",
    },
  };
}

export function accountAddress(keystore: Keystore): bigint {
  return poseidon2Hash([
    BigInt(keystore.eth_address),
    BigInt(keystore.nullifying_public_key),
  ]);
}

export function registryLeaf(keystore: Keystore): bigint {
  return poseidon2Hash([
    accountAddress(keystore),
    BigInt(keystore.signer.address),
    BigInt(keystore.signer.is_owner),
    BigInt(keystore.signer.ecdsa_enabled),
    BigInt(keystore.signer.auth_proof_vk_hash),
    BigInt(keystore.signer.permission_hash),
  ]);
}

export function updateNullifier(index: bigint): bigint {
  return poseidon2Hash([SECRET, index, 1n]);
}

export function nullifierKey(index: bigint): bigint {
  return updateNullifier(index);
}

export function formatIMTProof(proof: IMTProof) {
  return {
    leafIdx: proof.leafIdx,
    leafKey: proof.leaf.key.toString(),
    leafNextIdx: proof.leaf.nextIdx,
    leafNextKey: proof.leaf.nextKey.toString(),
    leafValue: proof.leaf.value.toString(),
    root: proof.root.toString(),
    siblings: proof.siblings.map(String).concat(
      Array(NULLIFIER_DEPTH - proof.siblings.length).fill("0"),
    ),
  };
}

export async function signHash(hash: Hex) {
  const signature = await signingAccount.sign({ hash });
  return {
    _is_some: true,
    _value: {
      pub_key_x: [...hexToBytes(`0x${signingAccount.publicKey.slice(4, 68)}`)],
      pub_key_y: [...hexToBytes(`0x${signingAccount.publicKey.slice(68)}`)],
      signature: [...hexToBytes(signature).slice(0, 64)],
    },
  };
}

// Noir still requires the payload of an absent Option. Derive its dimensions
// from the ABI so the unused recursive proof matches the installed backend.
type AbiType = CompiledCircuit["abi"]["parameters"][number]["type"];

function zeroValue(type: AbiType): InputMap[string] {
  switch (type.kind) {
    case "field":
    case "integer":
      return "0";
    case "boolean":
      return false;
    case "array":
      return Array.from({ length: type.length }, () => zeroValue(type.type));
    case "struct":
      return Object.fromEntries(type.fields.map(field => [field.name, zeroValue(field.type)]));
    case "tuple":
      return type.fields.map(zeroValue);
    default:
      throw new Error(`Unsupported fixture type: ${type.kind}`);
  }
}

export function emptyInput(circuit: CompiledCircuit, name: string) {
  const parameter = circuit.abi.parameters.find(parameter => parameter.name === name);
  if (!parameter) throw new Error(`Unknown circuit input: ${name}`);
  return zeroValue(parameter.type);
}

export const fieldHex = (value: bigint | number | string) => toHex(BigInt(value), { size: 32 });

export async function proveAndVerify(circuit: CompiledCircuit, inputs: InputMap) {
  const started = performance.now();
  const { witness } = await new Noir(circuit).execute(inputs);
  const witnessed = performance.now();
  const api = await Barretenberg.new({ threads: 2 });
  try {
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    const options = { verifierTarget: "evm" as const };
    const ready = performance.now();
    const proof = await backend.generateProof(witness, options);
    const proved = performance.now();
    const valid = await backend.verifyProof(proof, options);
    const verified = performance.now();
    console.log(
      `Timing: witness ${((witnessed - started) / 1000).toFixed(2)}s; ` +
      `backend setup ${((ready - witnessed) / 1000).toFixed(2)}s; ` +
      `prove ${((proved - ready) / 1000).toFixed(2)}s; ` +
      `verify ${((verified - proved) / 1000).toFixed(2)}s`,
    );
    expect(valid).toBe(true);
    return proof;
  } finally {
    await api.destroy();
  }
}
