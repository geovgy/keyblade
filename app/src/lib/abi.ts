import { parseAbi, parseAbiParameters } from "viem";
export const accountFactoryAbi = parseAbi([
  "function getAddress(address implementation, bytes32 owner_, uint256 chainId_, uint256 nonce) view returns (address)",
  "function createAccount(address implementation, bytes32 owner_, uint256 chainId_, uint256 nonce) returns (address)",
]);
export const accountAbi = parseAbi([
  "function owner() view returns (bytes32)",
  "function registry() view returns (address,uint256)",
  "function execute(address dest,uint256 value,bytes func)",
  "function executeBatch((address target, uint256 value, bytes data)[] calls)",
]);
export const entryPointAbi = parseAbi([
  "function getNonce(address sender,uint192 key) view returns (uint256)",
]);
export const honkSignatureParameters = parseAbiParameters(
  "(bytes proof,bool isOwner,bytes32 nullifier,uint256 rootsHash,bytes permission)",
);
export const permissionParameters = parseAbiParameters(
  "(address account,uint64 chainId,uint256 startTime,uint256 endTime,bytes callData)",
);
