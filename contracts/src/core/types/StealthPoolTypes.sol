// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {RegistrySignals} from "./AccountRegistryTypes.sol";

enum TokenType {
    ERC20,
    ERC721,
    ERC1155,
    ERC6909
}

enum TransferType {
    ALL,
    DEPOSIT_OR_TRANSFER,
    WITHDRAWAL
}

struct DepositNote {
    TokenType tokenType;
    address token;
    uint256 id;
    uint256 amount;
    uint256 recipientHash;
    bytes   ciphertext;
}

struct DepositRequest {
    address sender;
    uint256 nonce;
    DepositNote[] notes;
}

struct AuthorizedDeposit {
    address authorizer;
    DepositRequest request;
    bytes signature;
    bytes authSignature;
}

struct WithdrawalNote {
    TokenType tokenType;
    address to;
    address token;
    uint256 id;
    uint256 amount;
}

struct JoinSplit {
    uint256 root;
    uint256[] nullifiers;
    uint256[] commitments;
    bytes[]   ciphertexts;
    WithdrawalNote[] withdrawals;
}

struct UTXORequest {
    uint64  chainId;
    JoinSplit[] joinSplits;
}

struct TransactionData {
    UTXORequest request;
    RegistrySignals registrySignals;
    bytes proof;
}

error Unauthorized(address sender);
error WrongTokenForGasPayment();
error MaxCostTooLow();
error InsufficientFundsToWithdraw();
error NoFundsToWithdraw();
error InvalidDeadline();
error UnauthorizedRequest();
error InvalidCrossChainToken();
error InvalidCommitment();
error InvalidEncryptedNote();
error InvalidToken();
error WithdrawalIdAlreadyExists();


// Pool Errors
error InvalidTokenAddress();
error InvalidAmount();
error InvalidRecipient();
error InvalidTransferType();
error InvalidUTXORoot();
error NullifierAlreadySpent();
error InvalidRegistryRoot();
error InvalidProof();
error InvalidNotesLength();
error InvalidChainID();
error NullVerifierAddress();
error InvalidDeposit(string message);
