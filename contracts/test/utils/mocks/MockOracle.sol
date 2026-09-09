// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {IOracle} from "../../../src/utils/interfaces/IOracle.sol";

contract MockOracle is IOracle {
    int256 internal _price;
    uint256 internal _startedAt;
    uint256 internal _updatedAt;

    function setRoundData(
        int256 price_,
        uint256 startedAt_,
        uint256 updatedAt_
    ) external {
        _price = price_;
        _startedAt = startedAt_;
        _updatedAt = updatedAt_;
    }

    function latestRoundData() external view returns (
        uint80 roundId,
        int256 answer,
        uint256 startedAt,
        uint256 updatedAt,
        uint80 answeredInRound
    ) {
        return (0, _price, _startedAt, _updatedAt, 0);
    }
}