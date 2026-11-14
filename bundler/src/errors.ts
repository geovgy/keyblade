export class RpcError extends Error {
  constructor(
    public readonly code: number,
    message: string,
    public readonly data?: unknown,
  ) {
    super(message);
    this.name = "RpcError";
  }
}
export const invalidParams = (message: string): RpcError =>
  new RpcError(-32602, message);
