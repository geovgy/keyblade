import { expect, test } from "bun:test";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import artifact from "../circuits/main/passkey_auth/target/passkey_auth.json";
import { passkeyFixture } from "./passkey-fixture";

const circuit = artifact as CompiledCircuit;
const execute = (inputs: ReturnType<typeof passkeyFixture>["inputs"]) => new Noir(circuit).execute(inputs);

test("accepts a genuine P-256 WebAuthn assertion, including extended browser client data", async () => {
  for (const extraClientData of [false, true]) await execute(passkeyFixture({ extraClientData }).inputs);
}, 30_000);

test("rejects a forged signature or a different credential key", async () => {
  const { inputs } = passkeyFixture();
  inputs.signature[0] ^= 1;
  await expect(execute(inputs)).rejects.toThrow();
  const second = passkeyFixture({ scalar: 2 }).inputs;
  second.signature = passkeyFixture().inputs.signature;
  await expect(execute(second)).rejects.toThrow();
});

test("binds the whole 256-bit message and registered signer", async () => {
  for (const input of ["message_hi", "message_lo", "signer_address"] as const) {
    const { inputs } = passkeyFixture();
    inputs[input] = (BigInt(inputs[input]) + 1n).toString();
    await expect(execute(inputs)).rejects.toThrow(input === "signer_address" ? "signer mismatch" : "message mismatch");
  }
  const { inputs } = passkeyFixture();
  inputs.challenge[0] ^= 1;
  inputs.message_hi = BigInt(`0x${Buffer.from(inputs.challenge.slice(0, 16)).toString("hex")}`).toString();
  await expect(execute(inputs)).rejects.toThrow("challenge mismatch");
});

test("rejects signed assertions with the wrong ceremony or missing UP/UV", async () => {
  await expect(execute(passkeyFixture({ type: "webauthn.create" }).inputs)).rejects.toThrow("client prefix");
  for (const flags of [0, 1, 4])
    await expect(execute(passkeyFixture({ flags }).inputs)).rejects.toThrow("UP and UV required");
});

test("rejects challenge in unsigned padding and truncated authenticator data", async () => {
  const { inputs } = passkeyFixture();
  inputs.client_data_len = 36; // Correct challenge exists only outside the signed prefix.
  await expect(execute(inputs)).rejects.toThrow("client length");
  inputs.client_data_len = 513;
  await expect(execute(inputs)).rejects.toThrow("client length");
  const truncated = passkeyFixture().inputs;
  truncated.authenticator_data_len = 36;
  await expect(execute(truncated)).rejects.toThrow("authenticator length");
});

test("requires the challenge delimiter and hashes every signed byte", async () => {
  const { inputs } = passkeyFixture();
  inputs.client_data[79] = 65;
  await expect(execute(inputs)).rejects.toThrow("challenge delimiter");
  const changed = passkeyFixture().inputs;
  changed.client_data[100] ^= 1;
  await expect(execute(changed)).rejects.toThrow();
  const changedAuth = passkeyFixture().inputs;
  changedAuth.authenticator_data[0] ^= 1;
  await expect(execute(changedAuth)).rejects.toThrow();
});
