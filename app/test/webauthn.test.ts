import { afterAll, expect, spyOn, test } from "bun:test";
import { hexToBytes, toHex } from "viem";
import { passkeyFixture } from "../../circuits/test/passkey-fixture";
import { assertPasskeyCredential, passkeySignerAddress, type PasskeyCredential } from "../src/lib/passkey";
import { base64url, derToRaw, enrollPasskey, provePasskey, validateClientData, validatePasskeyAssertion } from "../src/lib/webauthn";
import { Prover } from "../src/lib/prover";

function der(raw: Uint8Array) {
  const parts = [raw.slice(0, 32), raw.slice(32)].flatMap(part => {
    while (part.length > 1 && part[0] === 0) part = part.slice(1);
    const value = part[0] & 128 ? [0, ...part] : [...part];
    return [2, value.length, ...value];
  });
  return new Uint8Array([48, parts.length, ...parts]);
}
function fixture() {
  const { assertion } = passkeyFixture();
  const id = new Uint8Array([1, 2, 3]);
  const saved: PasskeyCredential = { id: toHex(id), publicKey: assertion.publicKey, rpId: "keyblade.exe.xyz", signerAddress: passkeySignerAddress(assertion.publicKey) };
  const credential = {
    type: "public-key", id: base64url(id), rawId: id.buffer,
    response: {
      clientDataJSON: new Uint8Array(assertion.clientDataJSON).buffer,
      authenticatorData: new Uint8Array(assertion.authenticatorData).buffer,
      signature: der(hexToBytes(assertion.signature)).buffer,
    },
  };
  return { assertion, saved, credential };
}
test("validates a genuinely signed WebAuthn assertion and decodes DER without losing scalar bytes", async () => {
  const { assertion, saved, credential } = fixture();
  expect(derToRaw(new Uint8Array(credential.response.signature))).toBe(assertion.signature);
  const inputs = await validatePasskeyAssertion(saved, assertion.challenge, credential, "https://keyblade.exe.xyz");
  expect(inputs.signer_address).toBe(saved.signerAddress);
  expect(inputs.signature).toHaveLength(64);
  for (const bad of [new Uint8Array(), new Uint8Array([48, 6, 2, 1, 128, 2, 1, 1]), new Uint8Array([48, 7, 2, 2, 0, 1, 2, 1, 1]), new Uint8Array([...der(hexToBytes(assertion.signature)), 0])])
    expect(() => derToRaw(bad)).toThrow();
});
test("rejects wrong credential, origin, ceremony, challenge, RP hash, flags, key and oversized data", async () => {
  const { assertion, saved, credential } = fixture();
  await expect(validatePasskeyAssertion(saved, assertion.challenge, { ...credential, id: "other" }, "https://keyblade.exe.xyz")).rejects.toThrow("credential");
  await expect(validatePasskeyAssertion(saved, assertion.challenge, credential, "https://other.example")).rejects.toThrow("origin");
  await expect(validatePasskeyAssertion(saved, `0x${"00".repeat(32)}`, credential, "https://keyblade.exe.xyz")).rejects.toThrow("challenge");
  for (const change of [{ type: "webauthn.create" }, { crossOrigin: "false" }, { crossOrigin: true }, { topOrigin: "https://other.example" }]) {
    const json = JSON.parse(new TextDecoder().decode(credential.response.clientDataJSON));
    const client = new TextEncoder().encode(JSON.stringify({ ...json, ...change }));
    expect(() => validateClientData(client, "webauthn.get", hexToBytes(assertion.challenge), "https://keyblade.exe.xyz")).toThrow();
  }
  for (const [offset, value, error] of [[0, 0, "RP ID"], [32, 1, "user verification"]] as const) {
    const auth = new Uint8Array(credential.response.authenticatorData).slice(); auth[offset] = value;
    await expect(validatePasskeyAssertion(saved, assertion.challenge, { ...credential, response: { ...credential.response, authenticatorData: auth.buffer } }, "https://keyblade.exe.xyz")).rejects.toThrow(error);
  }
  const other = passkeyFixture({ scalar: 2 }).assertion.publicKey;
  await expect(validatePasskeyAssertion({ ...saved, publicKey: other, signerAddress: passkeySignerAddress(other) }, assertion.challenge, credential, "https://keyblade.exe.xyz")).rejects.toThrow("saved public key");
  const long = new Uint8Array(513).fill(32); long.set(new Uint8Array(credential.response.clientDataJSON));
  await expect(validatePasskeyAssertion(saved, assertion.challenge, { ...credential, response: { ...credential.response, clientDataJSON: long.buffer } }, "https://keyblade.exe.xyz")).rejects.toThrow("81–512");
  expect(() => assertPasskeyCredential({ ...saved, signerAddress: passkeySignerAddress(other) })).toThrow("binding");
});

const originals = ["window", "navigator", "PublicKeyCredential"].map(key => [key, Object.getOwnPropertyDescriptor(globalThis, key)] as const);
afterAll(() => { for (const [key, descriptor] of originals) { if (descriptor) Object.defineProperty(globalThis, key, descriptor); else Reflect.deleteProperty(globalThis, key); } });
test("enrollment exports P-256 key, uses fresh handles and excludes saved credentials; cancellation submits nothing", async () => {
  const { saved } = fixture();
  const key = await crypto.subtle.importKey("raw", new Uint8Array(hexToBytes(saved.publicKey)), { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  const spki = await crypto.subtle.exportKey("spki", key);
  const requests: PublicKeyCredentialCreationOptions[] = [];
  Object.defineProperty(globalThis, "window", { configurable: true, value: { isSecureContext: true, location: { hostname: saved.rpId, origin: "https://keyblade.exe.xyz" } } });
  Object.defineProperty(globalThis, "PublicKeyCredential", { configurable: true, value: class {} });
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { credentials: {
    create: async ({ publicKey }: { publicKey: PublicKeyCredentialCreationOptions }) => {
      requests.push(publicKey);
      const auth = new Uint8Array(37); auth.set(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(saved.rpId)))); auth[32] = 69;
      return { type: "public-key", id: base64url(hexToBytes(saved.id)), rawId: new Uint8Array(hexToBytes(saved.id)).buffer, response: {
        clientDataJSON: new TextEncoder().encode(JSON.stringify({ type: "webauthn.create", challenge: base64url(new Uint8Array(publicKey.challenge as ArrayBuffer)), origin: "https://keyblade.exe.xyz", crossOrigin: false })).buffer,
        getPublicKey: () => spki, getPublicKeyAlgorithm: () => -7, getAuthenticatorData: () => auth.buffer,
      } };
    },
    get: async () => { throw new DOMException("Cancelled", "NotAllowedError"); },
  } } });
  expect(await enrollPasskey("Test owner", [saved])).toEqual(saved);
  await enrollPasskey("Test owner", [saved]);
  expect(toHex(new Uint8Array(requests[0].user.id as ArrayBuffer))).not.toBe(toHex(new Uint8Array(requests[1].user.id as ArrayBuffer)));
  expect(requests[0].excludeCredentials).toHaveLength(1);
  expect(requests[0].authenticatorSelection?.userVerification).toBe("required");
  const inner = new Prover("passkey_auth");
  const preload = spyOn(inner, "preload").mockResolvedValue(undefined);
  const prove = spyOn(inner, "prove");
  const destroy = spyOn(inner, "destroy");
  try {
    await expect(provePasskey(saved, `0x${"11".repeat(32)}`, undefined, inner)).rejects.toThrow("cancelled");
    expect(preload).toHaveBeenCalledTimes(1);
    expect(prove).not.toHaveBeenCalled();
    expect(destroy).toHaveBeenCalledTimes(1);
  } finally { preload.mockRestore(); prove.mockRestore(); destroy.mockRestore(); }
  Object.defineProperty(globalThis, "window", { configurable: true, value: { isSecureContext: false } });
  await expect(enrollPasskey("Test owner", [])).rejects.toThrow("HTTPS or localhost");
});
