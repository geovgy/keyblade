import { Noir, type InputMap, type CompiledCircuit } from "@noir-lang/noir_js";
import { Barretenberg, type ProofData, UltraHonkBackend, type UltraHonkBackendOptions } from "@aztec-foundation/bb.js";
import { readFile } from "node:fs/promises";

export type CircuitType = "registry_set" | "stealth_account_w_role_signature";

function getCircuitPath(type: CircuitType): string {
  return `../circuits/main/${type}/target/${type}.json`;
}

async function getCircuit(type: CircuitType): Promise<CompiledCircuit> {
  const artifact = await readFile(new URL(getCircuitPath(type), import.meta.url), "utf8");
  return JSON.parse(artifact) as CompiledCircuit;
}

export class Prover {
  private _backend: UltraHonkBackend | undefined
  private _circuitType: CircuitType
  private _noir: Noir | undefined
  private _api: Barretenberg | undefined

  private _initialized = false

  constructor(circuit: CircuitType) {
    this._circuitType = circuit
  }

  get backend() {
    if (!this._backend) {
      throw new Error("Prover not initialized")
    }
    return this._backend
  }

  get noir() {
    if (!this._noir) {
      throw new Error("Prover not initialized")
    }
    return this._noir
  }

  async init() {
    if (this._initialized) return
    const circuit = await getCircuit(this._circuitType)
    this._noir = new Noir(circuit)
    const api = await Barretenberg.new()
    this._api = api
    this._backend = new UltraHonkBackend(circuit.bytecode, api)
    this._initialized = true
  }

  async prove(inputs: InputMap, options: UltraHonkBackendOptions = { verifierTarget: "evm" }) {
    await this.init()
    const { witness } = await this.noir.execute(inputs)
    return await this.backend.generateProof(witness, options)
  }

  async verify(proof: ProofData, options: UltraHonkBackendOptions = { verifierTarget: "evm" }) {
    await this.init()
    return await this.backend.verifyProof(proof, options)
  }

  async getVerificationKey(options: UltraHonkBackendOptions = { verifierTarget: "evm" }) {
    await this.init()
    return await this.backend.getVerificationKey(options)
  }

  async getSolidityVerifier(options: UltraHonkBackendOptions = { verifierTarget: "evm" }) {
    const vk = await this.getVerificationKey(options)
    return await this.backend.getSolidityVerifier(vk, options)
  }

  async destroy() {
    const api = this._api
    this._api = undefined
    this._backend = undefined
    this._noir = undefined
    this._initialized = false
    await api?.destroy()
  }
}
