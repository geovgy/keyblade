import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { keccak256, toHex } from "viem";
import artifact from "../../circuits/circuits/main/passkey_auth/target/passkey_auth.json";
import metadata from "../src/lib/passkey-vk.json";
import { PASSKEY_VK_HASH, passkeyAuthInputs, passkeySignerAddress } from "../src/lib/passkey";
import { FIELD } from "../src/lib/keystore";
import { passkeyFixture } from "../../circuits/test/passkey-fixture";

test("passkey registration address commits to a valid P-256 public key", () => {
  const { assertion } = passkeyFixture();
  expect(passkeySignerAddress(assertion.publicKey).toLowerCase()).toBe(`0x${keccak256(`0x${assertion.publicKey.slice(4)}`).slice(-40)}`);
  expect(() => passkeySignerAddress("0x04")).toThrow();
  expect(() => passkeySignerAddress(`0x04${"00".repeat(64)}`)).toThrow("P-256 curve");
  expect(passkeySignerAddress(passkeyFixture({ scalar: 2 }).assertion.publicKey)).not.toBe(passkeySignerAddress(assertion.publicKey));
});

test("bundled VK metadata matches compiled bytecode and is a canonical circuit field", () => {
  expect(metadata.bytecodeHash).toBe(createHash("sha256").update(artifact.bytecode).digest("hex"));
  expect(BigInt(PASSKEY_VK_HASH)).toBeGreaterThan(0n);
  expect(BigInt(PASSKEY_VK_HASH)).toBeLessThan(FIELD);
  expect(metadata.verifierTarget).toBe("noir-recursive");
});

test("assertion inputs normalize high-s signatures and preserve both challenge halves", () => {
  const { assertion } = passkeyFixture();
  const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const s = BigInt(`0x${assertion.signature.slice(66)}`);
  const flipped = `${assertion.signature.slice(0, 66)}${toHex(order - s, { size: 32 }).slice(2)}` as const;
  const inputs = passkeyAuthInputs(assertion);
  expect(passkeyAuthInputs({ ...assertion, signature: flipped }).signature).toEqual(inputs.signature);
  expect(`${BigInt(inputs.message_hi).toString(16).padStart(32, "0")}${BigInt(inputs.message_lo).toString(16).padStart(32, "0")}`).toBe(assertion.challenge.slice(2));
  expect(inputs.client_data).toHaveLength(512);
});

test("rejects malformed assertion lengths and scalars before proof generation", () => {
  const { assertion } = passkeyFixture();
  expect(() => passkeyAuthInputs({ ...assertion, challenge: "0x01" })).toThrow("32-byte challenge");
  expect(() => passkeyAuthInputs({ ...assertion, signature: "0x01" })).toThrow("raw 64-byte");
  expect(() => passkeyAuthInputs({ ...assertion, signature: `0x${"00".repeat(64)}` })).toThrow("scalar");
  expect(() => passkeyAuthInputs({ ...assertion, clientDataJSON: new Uint8Array(513) })).toThrow();
  expect(() => passkeyAuthInputs({ ...assertion, authenticatorData: new Uint8Array(36) })).toThrow();
});
