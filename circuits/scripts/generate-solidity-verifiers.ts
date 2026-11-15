import { Prover, type CircuitType } from "../src/prover"
import { mkdirSync, writeFileSync } from "fs"
import path from "path"

const CIRCUITS: CircuitType[] = ["registry_set", "stealth_account_w_role_signature"]

function getVerifierFileName(circuit: CircuitType): string {
  if (circuit === "stealth_account_w_role_signature") {
    return "AccountSignatureHonkVerifier.sol"
  }
  return "RegistrySetHonkVerifier.sol"
}

async function generateAndWriteSolidityVerifierFor(circuit: CircuitType) {
  const prover = new Prover(circuit)
  try {
    const solidityVerifier = (await prover.getSolidityVerifier({ verifierTarget: "evm" }))
      .replace(/[\t ]+$/gm, "")
    const fileName = getVerifierFileName(circuit)
    const targetPath = path.join(__dirname, "../circuits/main/", circuit, "target", fileName)
    const contractsPath = path.join(__dirname, "../../contracts/src/verifiers", fileName)
    mkdirSync(path.dirname(contractsPath), { recursive: true })
    writeFileSync(targetPath, solidityVerifier)
    writeFileSync(contractsPath, solidityVerifier)
  } finally {
    await prover.destroy()
  }
}

async function main() {
  console.log(`Generating solidity verifiers for ${CIRCUITS.length} circuits:`)
  for (const circuit of CIRCUITS) {
    console.log(`- ${circuit}`)
    const started = performance.now()
    await generateAndWriteSolidityVerifierFor(circuit)
    console.log(`  Updated ${getVerifierFileName(circuit)} in ${((performance.now() - started) / 1000).toFixed(2)}s`)
  }
  console.log("Done")
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error)
    process.exit(1)
  })
