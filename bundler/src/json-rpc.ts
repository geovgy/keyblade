import { RpcError } from "./errors";
type Dispatch = (method: string, params: unknown[]) => Promise<unknown>;
const failure = (
  id: unknown,
  code: number,
  message: string,
  data?: unknown,
) => ({
  jsonrpc: "2.0",
  id,
  error: { code, message, ...(data === undefined ? {} : { data }) },
});
async function single(
  payload: unknown,
  dispatch: Dispatch,
): Promise<unknown | undefined> {
  if (!payload || typeof payload !== "object" || Array.isArray(payload))
    return failure(null, -32600, "Invalid Request");
  const p = payload as Record<string, unknown>;
  const hasId = Object.prototype.hasOwnProperty.call(p, "id");
  const validId =
    p.id === null ||
    typeof p.id === "string" ||
    (typeof p.id === "number" && Number.isFinite(p.id));
  if (
    p.jsonrpc !== "2.0" ||
    typeof p.method !== "string" ||
    (hasId && !validId)
  )
    return failure(null, -32600, "Invalid Request");
  if (p.params !== undefined && !Array.isArray(p.params)) {
    return hasId
      ? failure(p.id, -32602, "Bundler methods require positional parameters")
      : undefined;
  }
  try {
    const result = await dispatch(p.method, (p.params ?? []) as unknown[]);
    return hasId
      ? {
          jsonrpc: "2.0",
          id: p.id,
          result: result === undefined ? null : result,
        }
      : undefined;
  } catch (error) {
    if (!hasId) return undefined;
    return error instanceof RpcError
      ? failure(p.id, error.code, error.message, error.data)
      : failure(p.id, -32603, "Internal error");
  }
}
export async function handleJsonRpc(
  payload: unknown,
  dispatch: Dispatch,
): Promise<unknown | undefined> {
  if (!Array.isArray(payload)) return single(payload, dispatch);
  if (!payload.length) return failure(null, -32600, "Invalid Request");
  const results = (
    await Promise.all(payload.map((p) => single(p, dispatch)))
  ).filter((p) => p !== undefined);
  return results.length ? results : undefined;
}
