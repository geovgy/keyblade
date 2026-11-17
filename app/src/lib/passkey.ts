import { getAddress, hexToBytes, keccak256, toHex, type Address, type Hex } from "viem";
import metadata from "./passkey-vk.json";

export const PASSKEY_VK_HASH = metadata.vkHash as Hex;
export type PasskeyCredential = { id: Hex; publicKey: Hex; rpId: string; signerAddress: Address };
export type RecursiveAuthProof = { vk: string[]; proof: string[]; vk_hash: string };

export function assertPasskeyCredential(value: PasskeyCredential) {
  if (!value || Object.keys(value).some(key => !["id", "publicKey", "rpId", "signerAddress"].includes(key)) ||
      !/^0x(?:[\da-f]{2}){1,1024}$/i.test(value.id) ||
      typeof value.rpId !== "string" || value.rpId.length > 253 ||
      !value.rpId.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
      typeof value.signerAddress !== "string" ||
      passkeySignerAddress(value.publicKey).toLowerCase() !== value.signerAddress.toLowerCase())
    throw new Error("Invalid passkey credential metadata or signer binding");
}
export function mergePasskeys(first: PasskeyCredential[], second: PasskeyCredential[]) {
  const result = new Map<string, PasskeyCredential>();
  for (const credential of [...first, ...second]) {
    assertPasskeyCredential(credential);
    const key = `${credential.rpId}:${credential.id.toLowerCase()}`;
    const old = result.get(key);
    if (old && old.publicKey.toLowerCase() !== credential.publicKey.toLowerCase())
      throw new Error("Conflicting passkey credential public key");
    result.set(key, credential);
  }
  return [...result.values()];
}
export const isPasskeySigner = (signer: { auth_proof_vk_hash: string }) =>
  BigInt(signer.auth_proof_vk_hash) === BigInt(PASSKEY_VK_HASH);
export function credentialForSigner(credentials: PasskeyCredential[], signer: { address: string; auth_proof_vk_hash: string }, hostname?: string) {
  if (!isPasskeySigner(signer)) return undefined;
  return credentials.find(credential => BigInt(credential.signerAddress) === BigInt(signer.address) &&
    (!hostname || hostname === credential.rpId || hostname.endsWith(`.${credential.rpId}`)));
}
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** The low 160 bits of keccak256(x || y), matching the passkey circuit. */
export function passkeySignerAddress(publicKey: string): Address {
  if (!/^0x04[\da-f]{128}$/i.test(publicKey))
    throw new Error("Enter a 65-byte uncompressed P-256 public key (0x04…)");
  const x = BigInt(`0x${publicKey.slice(4, 68)}`);
  const y = BigInt(`0x${publicKey.slice(68)}`);
  if (x >= P || y >= P || (y * y - x * x * x + 3n * x - B) % P !== 0n)
    throw new Error("Public key is not on the P-256 curve");
  return getAddress(`0x${keccak256(`0x${publicKey.slice(4)}`).slice(-40)}`);
}

/** Browser assertion bytes; signature is raw 64-byte r || s, not ASN.1 DER. */
export function passkeyAuthInputs(assertion: {
  publicKey: Hex;
  signature: Hex;
  challenge: Hex;
  clientDataJSON: Uint8Array;
  authenticatorData: Uint8Array;
}) {
  const signerAddress = passkeySignerAddress(assertion.publicKey);
  if (!/^0x[\da-f]{64}$/i.test(assertion.challenge)) throw new Error("Expected a 32-byte challenge");
  if (!/^0x[\da-f]{128}$/i.test(assertion.signature)) throw new Error("Expected a raw 64-byte P-256 signature");
  const r = BigInt(`0x${assertion.signature.slice(2, 66)}`);
  const s = BigInt(`0x${assertion.signature.slice(66)}`);
  if (r === 0n || r >= ORDER || s === 0n || s >= ORDER) throw new Error("Invalid P-256 signature scalar");
  const signature = hexToBytes(`${toHex(r, { size: 32 })}${toHex(s > ORDER / 2n ? ORDER - s : s, { size: 32 }).slice(2)}`);
  function padded(bytes: Uint8Array, min: number, max: number) {
    if (bytes.length < min || bytes.length > max) throw new Error(`Assertion data must be ${min}–${max} bytes`);
    return [...bytes, ...Array(max - bytes.length).fill(0)];
  }
  return {
    message_hi: BigInt(`0x${assertion.challenge.slice(2, 34)}`).toString(),
    message_lo: BigInt(`0x${assertion.challenge.slice(34)}`).toString(),
    signer_address: signerAddress,
    public_key_x: [...hexToBytes(`0x${assertion.publicKey.slice(4, 68)}`)],
    public_key_y: [...hexToBytes(`0x${assertion.publicKey.slice(68)}`)],
    signature: [...signature],
    challenge: [...hexToBytes(assertion.challenge)],
    client_data: padded(assertion.clientDataJSON, 81, 512),
    client_data_len: assertion.clientDataJSON.length,
    authenticator_data: padded(assertion.authenticatorData, 37, 128),
    authenticator_data_len: assertion.authenticatorData.length,
  };
}
