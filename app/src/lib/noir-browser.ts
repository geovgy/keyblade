import { acvm, abi } from "@noir-lang/noir_js";
import acvmUrl from "@noir-lang/acvm_js/web/acvm_js_bg.wasm?url";
import abiUrl from "@noir-lang/noirc_abi/web/noirc_abi_wasm_bg.wasm?url";

let initialization: Promise<unknown> | undefined;
export async function initializeNoirBrowser() {
  initialization ??= Promise.all([
    acvm.default({ module_or_path: acvmUrl }),
    abi.default({ module_or_path: abiUrl }),
  ]).catch((error) => {
    initialization = undefined;
    throw error;
  });
  await initialization;
}
