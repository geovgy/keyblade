import { join } from "node:path";
import {
  createPublicClient,
  createWalletClient,
  http,
  type Abi,
  type Address,
  type Hex,
} from "viem";
import type { HDAccount } from "viem/accounts";
import { foundry } from "viem/chains";

type Artifact = {
  abi: Abi;
  bytecode: {
    object: Hex;
    linkReferences?: Record<string, Record<string, { start: number; length: number }[]>>;
  };
};

export async function deploySandbox(rpc: string, account: HDAccount, artifacts: string) {
  const transport = http(rpc, { retryCount: 0 });
  const client = createPublicClient({ chain: foundry, transport });
  const wallet = createWalletClient({ chain: foundry, transport, account });
  const libraries = new Map<string, Address>();

  async function deploy(file: string, args: unknown[] = []) {
    const artifact: Artifact = await Bun.file(join(artifacts, file)).json();
    let bytecode: string = artifact.bytecode.object;
    for (const [source, refs] of Object.entries(artifact.bytecode.linkReferences ?? {})) {
      for (const [name, positions] of Object.entries(refs)) {
        const library = `${source.split("/").pop()}/${name}.json`;
        let address = libraries.get(library);
        if (!address) {
          address = (await deploy(library)).address;
          libraries.set(library, address);
        }
        for (const { start, length } of positions) {
          const offset = 2 + start * 2;
          bytecode = bytecode.slice(0, offset) + address.slice(2) + bytecode.slice(offset + length * 2);
        }
      }
    }
    const hash = await wallet.deployContract({ abi: artifact.abi, bytecode: bytecode as Hex, args });
    const receipt = await client.waitForTransactionReceipt({ hash });
    if (receipt.status !== "success" || !receipt.contractAddress)
      throw new Error(`Sandbox deployment failed for ${file}`);
    return { address: receipt.contractAddress, block: receipt.blockNumber.toString() };
  }

  // Deploy EntryPoint normally so its constructor also installs SenderCreator.
  const { address: entryPoint } = await deploy("EntryPoint.sol/EntryPoint.json");
  const { address: poseidon } = await deploy("Poseidon2Yul.sol/Poseidon2Yul_BN254.json");
  const { address: registryVerifier } = await deploy("RegistrySetHonkVerifier.sol/HonkVerifier.json");
  const { address: registry, block } = await deploy("AccountRegistry.sol/AccountRegistry.json", [poseidon, registryVerifier]);
  const { address: authVerifier } = await deploy("AccountSignatureHonkVerifier.sol/HonkVerifier.json");
  const { address: authorization } = await deploy("AccountAuthorization.sol/AccountAuthorization.json", [registry, authVerifier]);
  const { address: implementation } = await deploy("AccountV08.sol/AccountV08.json", [entryPoint, registry, authorization]);
  const { address: factory } = await deploy("AccountFactory.sol/AccountFactory.json");
  const { address: simulation } = await deploy("EEZBundlerSimulation.sol/EEZBundlerSimulation.json", [entryPoint]);
  return { entryPoint, registry, block, authorization, implementation, factory, simulation };
}
