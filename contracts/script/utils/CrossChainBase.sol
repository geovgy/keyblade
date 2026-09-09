// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

abstract contract CrossChainBase {
  enum ChainIndex {
    ArbitrumSepolia,
    BaseSepolia,
    OptimismSepolia
  }

  uint64[] internal _supportedChainIds = [
    421614, // Arbitrum Sepolia
    84532, // Base Sepolia
    11155420 // Optimism Sepolia
  ];

  function _isSupportedChain(uint64 chainId) internal view returns (bool) {
    for (uint8 i; i < _supportedChainIds.length; i++) {
      if (_supportedChainIds[i] == chainId) {
        return true;
      }
    }
    return false;
  }

  function _getWrappedNativeAddress() internal view returns (address) {
    if (block.chainid == _supportedChainIds[uint256(ChainIndex.ArbitrumSepolia)]) {
      return 0xE591bf0A0CF924A0674d7792db046B23CEbF5f34;
    } else if (block.chainid == _supportedChainIds[uint256(ChainIndex.BaseSepolia)]) {
      return 0x4200000000000000000000000000000000000006;
    } else if (block.chainid == _supportedChainIds[uint256(ChainIndex.OptimismSepolia)]) {
      return 0x4200000000000000000000000000000000000006;
    } else {
      return address(0);
    }
  }
}