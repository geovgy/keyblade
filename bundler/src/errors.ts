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

export class ComposerFeeRejection extends RpcError {
  constructor() {
    super(-32500, "EEZ composer rejected the UserOperation's priority fee. Refresh the proof to sign with a new fee quote.");
  }
}
