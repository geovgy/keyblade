import { hexToBytes, toHex, type Hex } from "viem";
import { assertDigest } from "./keystore";
import { PASSKEY_VK_HASH, assertPasskeyCredential, passkeyAuthInputs, passkeySignerAddress, type PasskeyCredential } from "./passkey";
import { Prover } from "./prover";

const bytes = (value: ArrayBuffer) => new Uint8Array(value);
const buffer = (value: Uint8Array) => new Uint8Array(value).buffer;
export const base64url = (value: Uint8Array) => btoa(String.fromCharCode(...value)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
function supported() {
  if (!window.isSecureContext || !navigator.credentials || typeof PublicKeyCredential === "undefined")
    throw new Error("Passkeys require a supported browser on HTTPS or localhost");
}
function ceremonyError(error: unknown): never {
  if (error instanceof DOMException && ["NotAllowedError", "AbortError"].includes(error.name))
    throw new Error("Passkey request was cancelled or timed out. Nothing was submitted.");
  if (error instanceof DOMException && error.name === "SecurityError")
    throw new Error("This passkey cannot be used on this site. Open its original HTTPS site or localhost.");
  throw error;
}
export function validateClientData(data: Uint8Array, type: string, challenge: Uint8Array, origin: string) {
  const client = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data));
  if (client.type !== type || client.challenge !== base64url(challenge) || client.origin !== origin ||
      (client.crossOrigin !== undefined && client.crossOrigin !== false) || client.topOrigin !== undefined)
    throw new Error("Passkey response has the wrong ceremony, challenge, or origin");
}
async function validateAuthenticator(data: Uint8Array, rpId: string) {
  if (data.length < 37 || (data[32] & 5) !== 5)
    throw new Error("Passkey requires user presence and user verification");
  const rpHash = bytes(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
  if (!equal(data.slice(0, 32), rpHash)) throw new Error("Passkey response has the wrong RP ID");
}
export async function enrollPasskey(name: string, existing: PasskeyCredential[]): Promise<PasskeyCredential> {
  supported();
  const rpId = window.location.hostname;
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  let credential: PublicKeyCredential | null;
  try {
    credential = await navigator.credentials.create({ publicKey: {
      rp: { id: rpId, name: "Keystore" },
      // A fresh user handle prevents resident authenticators replacing an older signer.
      user: { id: crypto.getRandomValues(new Uint8Array(32)), name, displayName: name },
      challenge, pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestation: "none", timeout: 60_000,
      excludeCredentials: existing.filter(c => c.rpId === rpId).map(c => ({ type: "public-key", id: buffer(hexToBytes(c.id)) })),
    } }) as PublicKeyCredential | null;
  } catch (error) { return ceremonyError(error); }
  if (!credential || credential.type !== "public-key" || credential.id !== base64url(bytes(credential.rawId)))
    throw new Error("Invalid passkey creation response");
  const response = credential.response as AuthenticatorAttestationResponse;
  if (typeof response.getPublicKey !== "function" || typeof response.getAuthenticatorData !== "function" || typeof response.getPublicKeyAlgorithm !== "function")
    throw new Error("This browser cannot export a passkey public key. Update your browser.");
  if (response.getPublicKeyAlgorithm() !== -7) throw new Error("Passkey must use P-256 / ES256");
  validateClientData(bytes(response.clientDataJSON), "webauthn.create", challenge, window.location.origin);
  await validateAuthenticator(bytes(response.getAuthenticatorData()), rpId);
  const spki = response.getPublicKey();
  if (!spki) throw new Error("Passkey public key is unavailable");
  const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  const publicKey = toHex(bytes(await crypto.subtle.exportKey("raw", key)));
  const saved = { id: toHex(bytes(credential.rawId)), publicKey, rpId, signerAddress: passkeySignerAddress(publicKey) };
  assertPasskeyCredential(saved);
  return saved;
}

/** Strict ASN.1 DER ECDSA sequence -> fixed-width r || s. */
export function derToRaw(signature: Uint8Array): Hex {
  if (signature.length < 8 || signature.length > 72 || signature[0] !== 0x30 || signature[1] !== signature.length - 2)
    throw new Error("Invalid DER passkey signature");
  let offset = 2;
  const parts = [];
  for (let i = 0; i < 2; i++) {
    if (signature[offset++] !== 2) throw new Error("Invalid DER signature integer");
    const length = signature[offset++];
    const part = signature.slice(offset, offset + length);
    if (!length || length > 33 || part.length !== length || (part[0] & 128) ||
        (length > 1 && part[0] === 0 && !(part[1] & 128))) throw new Error("Invalid DER signature scalar");
    offset += length;
    const scalar = part[0] === 0 ? part.slice(1) : part;
    if (scalar.length > 32) throw new Error("Invalid DER signature scalar length");
    parts.push(...Array(32 - scalar.length).fill(0), ...scalar);
  }
  if (offset !== signature.length) throw new Error("Trailing DER signature bytes");
  return toHex(new Uint8Array(parts));
}

export async function validatePasskeyAssertion(saved: PasskeyCredential, digest: Hex, credential: {
  type: string; id: string; rawId: ArrayBuffer;
  response: { clientDataJSON: ArrayBuffer; authenticatorData: ArrayBuffer; signature: ArrayBuffer };
}, origin: string) {
  assertPasskeyCredential(saved);
  assertDigest(digest);
  if (credential.type !== "public-key" || credential.id !== base64url(bytes(credential.rawId)) ||
      !equal(bytes(credential.rawId), hexToBytes(saved.id))) throw new Error("A different passkey credential was returned");
  const clientDataJSON = bytes(credential.response.clientDataJSON), authenticatorData = bytes(credential.response.authenticatorData);
  validateClientData(clientDataJSON, "webauthn.get", hexToBytes(digest), origin);
  const prefix = `{"type":"webauthn.get","challenge":"${base64url(hexToBytes(digest))}",`;
  if (!new TextDecoder().decode(clientDataJSON).startsWith(prefix)) throw new Error("Browser client data is not supported by the passkey circuit");
  await validateAuthenticator(authenticatorData, saved.rpId);
  const inputs = passkeyAuthInputs({ publicKey: saved.publicKey, signature: derToRaw(bytes(credential.response.signature)), challenge: digest, clientDataJSON, authenticatorData });
  const key = await crypto.subtle.importKey("raw", buffer(hexToBytes(saved.publicKey)), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const clientHash = bytes(await crypto.subtle.digest("SHA-256", buffer(clientDataJSON)));
  const message = new Uint8Array([...authenticatorData, ...clientHash]);
  if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(inputs.signature), message))
    throw new Error("Passkey signature does not match the saved public key");
  return inputs;
}
export async function provePasskey(saved: PasskeyCredential, digest: Hex, onProgress?: (stage: string) => void, preparedProver?: Prover) {
  supported();
  assertPasskeyCredential(saved);
  assertDigest(digest);
  const hostname = window.location.hostname;
  if (hostname !== saved.rpId && !hostname.endsWith(`.${saved.rpId}`)) throw new Error("Passkey belongs to another site");
  const inner = preparedProver ?? new Prover("passkey_auth", undefined, onProgress);
  inner.setProgress(onProgress);
  try {
    onProgress?.("Preparing passkey proof engine…");
    await inner.preload();
    onProgress?.("Approve with your passkey…");
    let credential: PublicKeyCredential | null;
    try { credential = await navigator.credentials.get({ publicKey: {
      challenge: buffer(hexToBytes(digest)), rpId: saved.rpId,
      allowCredentials: [{ type: "public-key", id: buffer(hexToBytes(saved.id)) }], userVerification: "required", timeout: 60_000,
    } }) as PublicKeyCredential | null; }
    catch (error) { return ceremonyError(error); }
    if (!credential) throw new Error("No passkey assertion returned. Nothing was submitted.");
    const inputs = await validatePasskeyAssertion(saved, digest, credential as PublicKeyCredential & { response: AuthenticatorAssertionResponse }, window.location.origin);
    const proof = await inner.prove(inputs);
    const auth = await inner.recursiveProof(proof);
    if (auth.vk_hash !== PASSKEY_VK_HASH) throw new Error("Passkey circuit verification key mismatch");
    return auth;
  } finally { await inner.destroy(); }
}
