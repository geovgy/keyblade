import type { Config } from "./config.ts";
import { handleJsonRpc } from "./json-rpc.ts";

type Dispatch = (method: string, params: unknown[]) => Promise<unknown>;
export function createHandler(
  config: Pick<Config, "apiKey" | "maxRequestBytes">,
  dispatch: Dispatch,
) {
  let active = 0;
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  const failure = (code: number, message: string) => ({
    jsonrpc: "2.0",
    id: null,
    error: { code, message },
  });
  return async (request: Request): Promise<Response> => {
    if (request.method !== "POST")
      return new Response("Use JSON-RPC POST", {
        status: 405,
        headers: { Allow: "POST" },
      });
    if (
      config.apiKey &&
      request.headers.get("authorization") !== `Bearer ${config.apiKey}`
    )
      return new Response("Unauthorized", { status: 401 });
    if (active >= 8)
      return json(failure(-32000, "Bundler is busy; retry shortly"), 503);
    const length = Number(request.headers.get("content-length") ?? 0);
    if (length > config.maxRequestBytes)
      return json(
        failure(-32600, "Request body exceeds the configured limit"),
        413,
      );
    active++;
    try {
      // Enforce the limit while reading streams too; Content-Length is not authoritative.
      const reader = request.body?.getReader();
      const chunks: Uint8Array[] = [];
      let size = 0;
      if (reader) {
        while (true) {
          const chunk = await reader.read();
          if (chunk.done) break;
          size += chunk.value.byteLength;
          if (size > config.maxRequestBytes) {
            await reader.cancel();
            return json(
              failure(-32600, "Request body exceeds the configured limit"),
              413,
            );
          }
          chunks.push(chunk.value);
        }
      }
      const bytes = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
      let payload: unknown;
      try {
        payload = JSON.parse(new TextDecoder().decode(bytes));
      } catch {
        return json(failure(-32700, "Parse error"));
      }
      if (Array.isArray(payload) && payload.length > 32)
        return json(
          failure(-32600, "At most 32 requests are allowed per batch"),
        );
      const response = await handleJsonRpc(payload, dispatch);
      return response === undefined
        ? new Response(null, { status: 204 })
        : json(response);
    } finally {
      active--;
    }
  };
}
