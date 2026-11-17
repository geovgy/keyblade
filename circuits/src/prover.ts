import { Noir, type InputMap, type CompiledCircuit } from "@noir-lang/noir_js";
import { Barretenberg, type ProofData, UltraHonkBackend, type UltraHonkBackendOptions } from "@aztec-foundation/bb.js";
import { readFile } from "node:fs/promises";
import { recursiveProofFields } from "./recursive";

export type CircuitType = "registry_set" | "stealth_account_w_role_signature" | "passkey_auth";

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
    const api = await Barretenberg.new({ threads: 2 })
    this._api = api
    this._backend = new UltraHonkBackend(circuit.bytecode, api)
    this._initialized = true
  }

  private get options(): UltraHonkBackendOptions {
    return { verifierTarget: this._circuitType === "passkey_auth" ? "noir-recursive" : "evm" }
  }

  async prove(inputs: InputMap, options: UltraHonkBackendOptions = this.options) {
    await this.init()
    const { witness } = await this.noir.execute(inputs)
    return await this.backend.generateProof(witness, options)
  }

  async verify(proof: ProofData, options: UltraHonkBackendOptions = this.options) {
    await this.init()
    return await this.backend.verifyProof(proof, options)
  }

  async getVerificationKey(options: UltraHonkBackendOptions = this.options) {
    await this.init()
    return await this.backend.getVerificationKey(options)
  }

  async getSolidityVerifier(options: UltraHonkBackendOptions = this.options) {
    const vk = await this.getVerificationKey(options)
    return await this.backend.getSolidityVerifier(vk, options)
  }

  async recursiveProof(proof: ProofData) {
    await this.init()
    if (this.options.verifierTarget !== "noir-recursive") throw new Error("Expected a recursive auth circuit")
    const artifacts = await this.backend.generateRecursiveProofArtifacts(proof.proof, proof.publicInputs.length, this.options)
    return recursiveProofFields(proof.proof, artifacts)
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
