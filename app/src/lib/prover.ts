import type { CompiledCircuit, InputMap, Noir } from "@noir-lang/noir_js";
import type {
  Barretenberg,
  ProofData,
  UltraHonkBackend,
} from "@aztec-foundation/bb.js";
import { recursiveProofFields } from "../../../circuits/src/recursive";
import { toHex } from "viem";
import {
  EVM_PROOF_SETTINGS,
  PROOF_BACKEND_VERSION,
  type PrecomputedVerificationKey,
} from "./proof-settings";

export type CircuitType = "registry_set" | "stealth_account_w_role_signature" | "passkey_auth";
type PreparedCircuit = CompiledCircuit & { precomputedVerificationKey?: PrecomputedVerificationKey };
const circuits = new Map<CircuitType, Promise<CompiledCircuit>>();
// Only public setup data is retained. No signature, witness or proof is cached.
let browserSrs: { pointsBuf: Uint8Array; g2Point: Uint8Array; numPoints: number } | undefined;

async function inflate(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([new Uint8Array(bytes)]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
const fromBase64 = (value: string) => Uint8Array.from(atob(value), c => c.charCodeAt(0));
async function sha256(value: Uint8Array) {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(value)))).slice(2);
}

async function loadCircuit(type: CircuitType): Promise<CompiledCircuit> {
  if (typeof window === "undefined") return fetchCircuit(type);
  let circuit = circuits.get(type);
  if (!circuit) {
    circuit = fetchCircuit(type).catch(error => {
      circuits.delete(type);
      throw error;
    });
    circuits.set(type, circuit);
  }
  return circuit;
}
async function fetchCircuit(type: CircuitType): Promise<CompiledCircuit> {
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
  private backendInitialization?: Promise<void>;
  private provingCircuit?: { name: string; bytecode: Uint8Array; verificationKey: Uint8Array };
  private compiled?: CompiledCircuit;
  private readonly type: CircuitType;
  private onProgress?: (stage: string) => void;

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

  setProgress(onProgress?: (stage: string) => void) {
    this.onProgress = onProgress;
  }

  /** Prepare public resources only; never executes a witness or generates a proof. */
  async preload() {
    await this.init();
    await Promise.all([
      this.initializeBackend(),
      typeof window !== "undefined"
        ? import("./noir-browser").then(module => module.preloadNoirBrowser())
        : Promise.resolve(),
    ]);
  }

  private async initialize() {
    this.onProgress?.("Loading circuit…");
    this.compiled ??= await loadCircuit(this.type);
    const key = (this.compiled as PreparedCircuit).precomputedVerificationKey;
    if (key) {
      const verificationKey = fromBase64(key.key);
      if (this.type !== "stealth_account_w_role_signature" ||
          key.backendVersion !== PROOF_BACKEND_VERSION || key.verifierTarget !== "evm" ||
          await sha256(new TextEncoder().encode(this.compiled.bytecode)) !== key.bytecodeHash ||
          await sha256(verificationKey) !== key.keyHash)
        throw new Error("Account circuit/verification key mismatch. Reload the latest app build.");
      this.provingCircuit = {
        name: this.type,
        bytecode: await inflate(fromBase64(this.compiled.bytecode)),
        verificationKey,
      };
    }
    // The browser witness engine stays disposable. The public proof engine can
    // be warmed before signing, but its proving workspace starts after Noir exits.
    if (typeof window === "undefined") {
      const { Noir } = await import("@noir-lang/noir_js");
      this.program = new Noir(this.compiled);
    }
  }

  private async initializeBackend() {
    if (this.honk) return;
    this.backendInitialization ??= this.createBackend().catch(error => {
      this.backendInitialization = undefined;
      throw error;
    });
    await this.backendInitialization;
  }

  private async createBackend() {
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
        const [crs, grumpkin] = await Promise.all([
          browserSrs ? Promise.resolve(undefined) : Crs.new(2 ** 20),
          GrumpkinCrs.new(2 ** 16),
        ]);
        if (browserSrs) {
          await api.srsInitSrs(browserSrs);
        } else {
          const { pointsBuf } = await api.srsInitSrs({
            pointsBuf: crs!.getG1Data(),
            numPoints: crs!.numPoints,
            g2Point: crs!.getG2Data(),
          });
          browserSrs = {
            pointsBuf: pointsBuf.length ? pointsBuf : crs!.getG1Data(),
            numPoints: crs!.numPoints,
            g2Point: crs!.getG2Data(),
          };
          // The required 2^20 points occupy 64 MiB, below the old 128 MiB
          // entry that failed in Chromium. Cache failures must not stop proving.
          if (pointsBuf.length)
            void crs!.cacheUncompressed(pointsBuf).catch(() => undefined);
        }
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
    await this.backendInitialization?.catch(() => undefined);
    const api = this.api;
    this.api = undefined;
    this.honk = undefined;
    this.program = undefined;
    this.initialization = undefined;
    this.backendInitialization = undefined;
    this.provingCircuit = undefined;
    await api?.destroy();
  }

  async prove(inputs: InputMap) {
    await this.init();
    this.onProgress?.("Preparing private witness…");
    const witness = await this.witness(inputs);
    await this.initializeBackend();
    this.onProgress?.("Generating proof in your browser…");
    if (this.provingCircuit) {
      const { proof, publicInputs } = await this.api!.circuitProve({
        circuit: this.provingCircuit,
        witness: await inflate(witness),
        settings: EVM_PROOF_SETTINGS,
      });
      const bytes = new Uint8Array(proof.length * 32);
      proof.forEach((field, index) => bytes.set(field, index * 32));
      return { proof: bytes, publicInputs: publicInputs.map(field => toHex(field)) };
    }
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
