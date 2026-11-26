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
    super(-32003, "EEZ Composer declined the signed priority fee. Retry the signed operation or refresh the proof for a new fee quote.", { code: "l1_tip_underfunded" });
  }
}
