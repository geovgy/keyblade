import { publicKeyToAddress } from "viem/accounts";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import {
  hexToBytes,
  isAddress,
  recoverPublicKey,
  type Address,
  type Hex,
} from "viem";

export const FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const ETHEREUM_ADDRESS_LIMIT = 1n << 160n;
const SECP256K1_ORDER =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export type SignerConfig = {
  address: Address;
  isOwner: boolean;
  ecdsaEnabled: boolean;
  authProofVkHash: Hex;
  permissionHash: Hex;
};
export type KeystoreIdentity = {
  ethAddress: Address;
  nullifyingSecret: string;
  accountAddress: string;
  generatedWallet?: true;
};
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
export type KeystoreLeafRecord = {
  keystore: Keystore;
  epoch: string;
  leafIndex: string;
  nonce: string;
  registryLeaf: string;
  txHash?: Hex;
};

// Noir fields must be canonical. Silent modular reduction would make the signed
// EIP-712 uint256 differ from the value the circuit actually authorizes.
export function field(value: string | bigint | number, name = "Field"): bigint {
  if (
    (typeof value === "number" && !Number.isSafeInteger(value)) ||
    (typeof value === "string" && !/^(?:\d+|0x[\da-fA-F]+)$/.test(value))
  )
    throw new Error(`${name} must be a canonical field integer`);
  const parsed = BigInt(value);
  if (parsed < 0n || parsed >= FIELD)
    throw new Error(`${name} must be between 0 and FIELD - 1`);
  return parsed;
}
export const hash = (values: (string | bigint | number)[]) =>
  poseidon2Hash(values.map((value) => field(value)));
function ethereumAddress(value: string, name: string) {
  const parsed = field(value, name);
  if (parsed >= ETHEREUM_ADDRESS_LIMIT)
    throw new Error(`${name} exceeds an Ethereum address`);
  return parsed;
}
export function assertKeystore(keystore: Keystore) {
  ethereumAddress(keystore.eth_address, "Ethereum address");
  field(keystore.nullifying_public_key, "Nullifying public key");
  ethereumAddress(keystore.signer.address, "Signer address");
  field(
    keystore.signer.auth_proof_vk_hash,
    "Authorization verification key hash",
  );
  field(keystore.signer.permission_hash, "Permission hash");
  if (
    typeof keystore.signer.is_owner !== "boolean" ||
    typeof keystore.signer.ecdsa_enabled !== "boolean"
  )
    throw new Error("Signer flags must be booleans");
}
export function assertIdentity(identity: KeystoreIdentity) {
  if (!isAddress(identity.ethAddress, { strict: false }))
    throw new Error("Invalid identity Ethereum address");
  field(identity.nullifyingSecret, "Nullifying secret");
  if (
    field(identity.accountAddress, "Account address") !==
    hash([identity.ethAddress, hash([identity.nullifyingSecret])])
  )
    throw new Error("Identity account address does not match its secret");
}
export function assertDigest(digest: Hex) {
  if (!/^0x[\da-fA-F]{64}$/.test(digest))
    throw new Error("Expected a 32 byte digest");
}
export function normalizeSignature(signature: Hex): Hex {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature))
    throw new Error("Expected 65 byte ECDSA signature");
  const v = Number.parseInt(signature.slice(-2), 16);
  if (![0, 1, 27, 28].includes(v)) throw new Error("Invalid ECDSA recovery id");
  const compact = signature.slice(0, 130) as Hex;
  const r = BigInt(`0x${compact.slice(2, 66)}`),
    s = BigInt(`0x${compact.slice(66)}`);
  if (r === 0n || r >= SECP256K1_ORDER || s === 0n || s >= SECP256K1_ORDER)
    throw new Error("Invalid ECDSA signature scalar");
  return compact;
}
export function signatureSecret(signature: Hex): string {
  const normalized = normalizeSignature(signature);
  return hash([
    BigInt(`0x${normalized.slice(2, 66)}`) % FIELD,
    BigInt(`0x${normalized.slice(66)}`) % FIELD,
  ]).toString();
}
export function createIdentity(
  ethAddress: Address,
  signature: Hex,
): KeystoreIdentity {
  if (!isAddress(ethAddress, { strict: false }))
    throw new Error("Invalid identity Ethereum address");
  const nullifyingSecret = signatureSecret(signature);
  return {
    ethAddress,
    nullifyingSecret,
    accountAddress: hash([ethAddress, hash([nullifyingSecret])]).toString(),
  };
}
export function makeKeystore(
  identity: KeystoreIdentity,
  signer: SignerConfig,
): Keystore {
  assertIdentity(identity);
  if (!isAddress(signer.address, { strict: false }))
    throw new Error("Invalid signer Ethereum address");
  if (identity.generatedWallet && BigInt(signer.address) === BigInt(identity.ethAddress))
    throw new Error("The browser-created wallet is reserved for account setup. Choose a different signer.");
  const keystore = {
    eth_address: identity.ethAddress,
    nullifying_public_key: hash([identity.nullifyingSecret]).toString(),
    signer: {
      address: signer.address,
      is_owner: signer.isOwner,
      ecdsa_enabled: signer.ecdsaEnabled,
      auth_proof_vk_hash: field(signer.authProofVkHash).toString(),
      permission_hash: field(signer.permissionHash).toString(),
    },
  };
  assertKeystore(keystore);
  return keystore;
}
export function accountAddress(k: Keystore) {
  assertKeystore(k);
  return hash([k.eth_address, k.nullifying_public_key]);
}
export function registryLeaf(k: Keystore) {
  return hash([
    accountAddress(k),
    k.signer.address,
    Number(k.signer.is_owner),
    Number(k.signer.ecdsa_enabled),
    k.signer.auth_proof_vk_hash,
    k.signer.permission_hash,
  ]);
}
export const updateNullifier = (secret: string, index: string) =>
  hash([secret, index, 1]);
export const nonceNullifier = (
  secret: string,
  address: Address,
  nonce: string,
) => hash([secret, address, nonce]);
export async function signatureWitness(
  digest: Hex,
  signature: Hex,
  expected: Address,
) {
  assertDigest(digest);
  if (!isAddress(expected, { strict: false }))
    throw new Error("Invalid expected signer Ethereum address");
  const compact = normalizeSignature(signature);
  const key = await recoverPublicKey({ hash: digest, signature });
  if (publicKeyToAddress(key).toLowerCase() !== expected.toLowerCase())
    throw new Error("Signature does not match signer");
  return {
    _is_some: true,
    _value: {
      pub_key_x: [...hexToBytes(`0x${key.slice(4, 68)}`)],
      pub_key_y: [...hexToBytes(`0x${key.slice(68)}`)],
      signature: [...hexToBytes(compact)],
    },
  };
}
export const accountConfigTypes = {
  AccountConfig: [
    { name: "chainId", type: "uint256" },
    { name: "account", type: "uint256" },
    { name: "keystoreLeaf", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "previousTreeEpoch", type: "uint256" },
    { name: "previousLeafIndex", type: "uint256" },
    { name: "isRegistering", type: "bool" },
  ],
} as const;
