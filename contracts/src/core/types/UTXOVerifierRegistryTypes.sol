// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

enum ProofType {
    FULL,
    PERMIT,
    EPHEMERAL
}

struct VerifierContext {
    ProofType proofType;
    address verifier;
    uint256 numOfTokens;
    uint256 numOfNullifiersPerToken;
    uint256 numOfCommitmentsPerToken;
}