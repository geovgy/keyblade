// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {DepositNote} from "./StealthPoolTypes.sol";

struct DMDeposit {
    address depositor;
    address delegate;
    address refundTo;
    uint256 nonce;
    DepositNote[] notes;
}