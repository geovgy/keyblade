import type { CompiledCircuit, InputMap, Noir } from "@noir-lang/noir_js";
import type {
  Barretenberg,
  ProofData,
  UltraHonkBackend,
} from "@aztec-foundation/bb.js";
import { recursiveProofFields } from "../../../circuits/src/recursive";

export type CircuitType = "registry_set" | "stealth_account_w_role_signature" | "passkey_auth";

async function loadCircuit(type: CircuitType): Promise<CompiledCircuit> {
  const base = import.meta.env?.BASE_URL ?? "/";
  const response = await fetch(`${base}circuits/${type}.json`);
  if (!response.ok)
    throw new Error(
      `Missing ${type} circuit. Run prepare:circuits before serving the app.`,
    );
  const circuit = (await response.json()) as CompiledCircuit;
  if (!circuit.bytecode || !circuit.abi)
    throw new Error(`Invalid ${type} circuit artifact`);
  return circuit;
}

/** One worker per proof session; callers release it in finally with destroy(). */
export class Prover {
  private api?: Barretenberg;
  private honk?: UltraHonkBackend;
  private program?: Noir;
  private initialization?: Promise<void>;
  private compiled?: CompiledCircuit;
  private readonly type: CircuitType;
  private readonly onProgress?: (stage: string) => void;

  constructor(
    type: CircuitType,
    circuit?: CompiledCircuit,
    onProgress?: (stage: string) => void,
  ) {
    this.type = type;
    this.compiled = circuit;
    this.onProgress = onProgress;
  }

  get circuit() {
    if (!this.compiled) throw new Error("Prover not initialized");
    return this.compiled;
  }
  get backend() {
    if (!this.honk) throw new Error("Prover not initialized");
    return this.honk;
  }
  get noir() {
    if (!this.program) throw new Error("Prover not initialized");
    return this.program;
  }

  async init() {
    this.initialization ??= this.initialize().catch((error) => {
      this.initialization = undefined;
      throw error;
    });
    await this.initialization;
  }

  private async initialize() {
    this.onProgress?.("Loading circuit…");
    this.compiled ??= await loadCircuit(this.type);
    // Browser witness execution uses a disposable worker. Do not allocate
    // either WASM engine while the user is still approving a signature.
    if (typeof window === "undefined") {
      const { Noir } = await import("@noir-lang/noir_js");
      this.program = new Noir(this.compiled);
    }
  }

  private async initializeBackend() {
    if (this.api) return;
    this.onProgress?.("Loading proof engine and proving parameters…");
    const { Barretenberg, UltraHonkBackend, Crs, GrumpkinCrs } = await import(
      "@aztec-foundation/bb.js"
    );
    // Own the handle before SRS initialization so a failed download or memory
    // allocation can be cleaned up instead of leaking a worker on each retry.
    const api = await Barretenberg.new({
      threads: 1,
      ...(typeof window !== "undefined"
        ? { skipSrsInit: true }
        : { srsSize: 2 ** 20 }),
    });
    this.api = api;
    try {
      if (typeof window !== "undefined") {
        const crs = await Crs.new(2 ** 20);
        // bb.js 6 caches the 2^21-point, 128 MiB uncompressed CRS in one
        // IndexedDB value, exceeding Chromium's per-value limit. Initialize
        // directly and let the browser HTTP cache retain the downloaded data.
        // Caching a proving parameter must never decide whether a proof works.
        await api.srsInitSrs({
          pointsBuf: crs.getG1Data(),
          numPoints: crs.numPoints,
          g2Point: crs.getG2Data(),
        });
        const grumpkin = await GrumpkinCrs.new(2 ** 16);
        await api.srsInitGrumpkinSrs({
          pointsBuf: grumpkin.getG1Data(),
          numPoints: grumpkin.numPoints,
        });
      }
      this.honk = new UltraHonkBackend(this.circuit.bytecode, api);
    } catch (error) {
      this.api = undefined;
      await api.destroy();
      throw error;
    }
  }

  private async witness(inputs: InputMap): Promise<Uint8Array> {
    if (typeof window === "undefined")
      return (await this.noir.execute(inputs)).witness;
    // Termination releases Noir's WASM memory BEFORE Barretenberg allocates its
    // proving workspace. Keeping both alive can exhaust browser memory.
    const worker = new Worker(new URL("./witness.worker.ts", import.meta.url), {
      type: "module",
    });
    try {
      return await new Promise<Uint8Array>((resolve, reject) => {
        const timer = setTimeout(
          () =>
            reject(
              new Error(
                "Witness generation timed out. No transaction was submitted.",
              ),
            ),
          120_000,
        );
        worker.onmessage = (
          event: MessageEvent<{ witness?: Uint8Array; error?: string }>,
        ) => {
          clearTimeout(timer);
          if (event.data.witness) resolve(event.data.witness);
          else
            reject(new Error(event.data.error ?? "Witness generation failed"));
        };
        worker.onerror = () => {
          clearTimeout(timer);
          reject(
            new Error(
              "Witness worker stopped unexpectedly. No transaction was submitted.",
            ),
          );
        };
        worker.postMessage({ circuit: this.circuit, inputs });
      });
    } finally {
      worker.terminate();
    }
  }

  async destroy() {
    await this.initialization?.catch(() => undefined);
    const api = this.api;
    this.api = undefined;
    this.honk = undefined;
    this.program = undefined;
    this.initialization = undefined;
    await api?.destroy();
  }

  async prove(inputs: InputMap) {
    await this.init();
    this.onProgress?.("Preparing private witness…");
    const witness = await this.witness(inputs);
    await this.initializeBackend();
    this.onProgress?.("Generating proof in your browser…");
    // These verifiers use ZK Keccak Honk; legacy `keccak: true` disables ZK.
    return this.backend.generateProof(witness, this.options);
  }

  private get options() {
    return { verifierTarget: this.type === "passkey_auth" ? "noir-recursive" as const : "evm" as const };
  }

  async verify(proof: ProofData) {
    await this.init();
    await this.initializeBackend();
    return this.backend.verifyProof(proof, this.options);
  }

  /** Supply this value as Option::some(auth_proof) to a keystore circuit. */
  async recursiveProof(proof: ProofData) {
    await this.init();
    await this.initializeBackend();
    if (this.options.verifierTarget !== "noir-recursive") throw new Error("Expected a recursive auth circuit");
    const artifacts = await this.backend.generateRecursiveProofArtifacts(proof.proof, proof.publicInputs.length, this.options);
    return recursiveProofFields(proof.proof, artifacts);
  }
}

/** Noir requires a correctly sized payload even for absent Option values. */
export function emptyInput(
  circuit: CompiledCircuit,
  name: string,
): InputMap[string] {
  type AbiType = CompiledCircuit["abi"]["parameters"][number]["type"];
  function zero(type: AbiType): InputMap[string] {
    switch (type.kind) {
      case "field":
      case "integer":
        return "0";
      case "boolean":
        return false;
      case "array":
        return Array.from({ length: type.length }, () => zero(type.type));
      case "struct":
        return Object.fromEntries(
          type.fields.map((field) => [field.name, zero(field.type)]),
        );
      case "tuple":
        return type.fields.map(zero);
      default:
        throw new Error("Unsupported ABI type");
    }
  }
  const parameter = circuit.abi.parameters.find(
    (parameter) => parameter.name === name,
  );
  if (!parameter) throw new Error(`Missing input ${name}`);
  return zero(parameter.type);
}
