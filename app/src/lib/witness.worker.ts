import { Noir, type CompiledCircuit, type InputMap } from "@noir-lang/noir_js";
import { initializeNoirBrowser } from "./noir-browser";

self.onmessage = async (
  event: MessageEvent<{ circuit: CompiledCircuit; inputs: InputMap }>,
) => {
  try {
    await initializeNoirBrowser();
    const { witness } = await new Noir(event.data.circuit).execute(
      event.data.inputs,
    );
    self.postMessage(
      { witness },
      { transfer: [witness.buffer as ArrayBuffer] },
    );
  } catch {
    // Circuit exceptions can contain private witness values. Keep them local.
    self.postMessage({
      error:
        "Could not prepare the private witness. Check the signer configuration and try again.",
    });
  }
};
