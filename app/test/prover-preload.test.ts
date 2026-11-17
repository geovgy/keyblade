import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { Barretenberg } from "@aztec-foundation/bb.js";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import { Prover } from "../src/lib/prover";

const artifact = await Bun.file(new URL("../public/circuits/stealth_account_w_role_signature.json", import.meta.url)).json();
afterEach(() => mock.restore());

test("concurrent public preloads share an engine without generating a witness or proof", async () => {
  const prover = new Prover("stealth_account_w_role_signature", artifact as CompiledCircuit);
  const allocation = spyOn(Barretenberg, "new");
  const proving = spyOn(Barretenberg.prototype, "circuitProve");
  try {
    await prover.init();
    const witness = spyOn(prover.noir, "execute");
    await Promise.all([prover.preload(), prover.preload()]);
    const proof = spyOn(prover.backend, "generateProof");
    await prover.preload();
    expect(allocation).toHaveBeenCalledTimes(1);
    expect(witness).not.toHaveBeenCalled();
    expect(proof).not.toHaveBeenCalled();
    expect(proving).not.toHaveBeenCalled();
  } finally { await prover.destroy(); }
  expect(() => prover.backend).toThrow("not initialized");
});

test("closing a builder during preload releases the engine once initialization finishes", async () => {
  const prover = new Prover("stealth_account_w_role_signature", artifact as CompiledCircuit);
  const original = Barretenberg.new.bind(Barretenberg);
  let release!: () => void, started!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const allocating = new Promise<void>(resolve => { started = resolve; });
  spyOn(Barretenberg, "new").mockImplementation(async options => {
    started();
    await gate;
    return original(options);
  });
  const destroy = spyOn(Barretenberg.prototype, "destroy");
  const warmup = prover.preload();
  await allocating;
  const cleanup = prover.destroy();
  release();
  await Promise.all([warmup, cleanup]);
  expect(destroy).toHaveBeenCalledTimes(1);
  expect(() => prover.backend).toThrow("not initialized");
});

test("a failed engine preload can be retried", async () => {
  const prover = new Prover("stealth_account_w_role_signature", artifact as CompiledCircuit);
  const allocation = spyOn(Barretenberg, "new").mockRejectedValueOnce(new Error("Engine unavailable"));
  try {
    await expect(prover.preload()).rejects.toThrow("Engine unavailable");
    await prover.preload();
    expect(allocation).toHaveBeenCalledTimes(2);
    expect(prover.backend).toBeDefined();
  } finally { await prover.destroy(); }
});

test.each(["bytecodeHash", "keyHash", "backendVersion"])(
  "a mismatched precomputed %s is rejected before allocating an engine",
  async field => {
    const circuit = structuredClone(artifact);
    circuit.precomputedVerificationKey[field] = "invalid";
    const prover = new Prover("stealth_account_w_role_signature", circuit as CompiledCircuit);
    const allocation = spyOn(Barretenberg, "new");
    try {
      await expect(prover.preload()).rejects.toThrow("verification key mismatch");
      expect(allocation).not.toHaveBeenCalled();
    } finally { await prover.destroy(); }
  },
);
