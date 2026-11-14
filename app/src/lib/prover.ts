import type { CompiledCircuit, InputMap, Noir } from "@noir-lang/noir_js";
import type {
  Barretenberg,
  ProofData,
  UltraHonkBackend,
} from "@aztec-foundation/bb.js";

export type CircuitType = "registry_set" | "stealth_account_w_role_signature";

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

  constructor(type: CircuitType, circuit?: CompiledCircuit) {
    this.type = type;
    this.compiled = circuit;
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
    const [circuit, { Noir }, { Barretenberg, UltraHonkBackend }] =
      await Promise.all([
        this.compiled ?? loadCircuit(this.type),
        import("@noir-lang/noir_js"),
        import("@aztec-foundation/bb.js"),
      ]);
    // Explicit WASM assets avoid Noir's relative URLs inside Vite's dependency cache.
    if (typeof window !== "undefined") {
      await (await import("./noir-browser")).initializeNoirBrowser();
    }
    // The checked-in VKs use 2^21 rows for registry_set and 2^20 for authorization.
    const api = await Barretenberg.new({
      threads: 1,
      srsSize: this.type === "registry_set" ? 2 ** 21 : 2 ** 20,
    });
    try {
      this.program = new Noir(circuit);
      this.honk = new UltraHonkBackend(circuit.bytecode, api);
      this.compiled = circuit;
      this.api = api;
    } catch (error) {
      await api.destroy();
      throw error;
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
    const { witness } = await this.noir.execute(inputs);
    // These verifiers use ZK Keccak Honk; legacy `keccak: true` disables ZK.
    return this.backend.generateProof(witness, { verifierTarget: "evm" });
  }

  async verify(proof: ProofData) {
    await this.init();
    return this.backend.verifyProof(proof, { verifierTarget: "evm" });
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
