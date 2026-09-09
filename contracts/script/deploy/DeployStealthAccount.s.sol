// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

// import {Script, console2} from "forge-std/Script.sol";
// import {SafeSingletonDeployer} from "safe-singleton-deployer-sol/src/SafeSingletonDeployer.sol";

// import {StealthAccountFactory} from "../../src/accounts/StealthAccountFactory.sol";
// import {StealthAccount} from "../../src/accounts/StealthAccount.sol";
// import {CrossChainBase} from "../utils/CrossChainBase.sol";

// contract DeployStealthAccount is Script, CrossChainBase {
//     function run() external {
//         uint256 deployerPrivateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
//         uint64 sourceChainId = uint64(vm.envUint("SOURCE_CHAIN_ID")); // Source Chain ID of MIST Registry
        
//         address registry = 0x81637a62891c2d663F894C15f6F029dF69080C5f;
//         address stealthPaymaster = 0x5839e01684425f0F03B19FE74AF23e95c5fCEf75;
//         bytes32 salt = keccak256(abi.encodePacked("MIST"));

//         require(_isSupportedChain(sourceChainId), "Source Chain ID is not supported");
//         require(_isSupportedChain(uint64(block.chainid)), "Chain ID is not supported");

//         console2.log("Deployment parameters...");
//         console2.log("Registry:", registry);
//         console2.log("Source Chain ID:", sourceChainId);
//         console2.log("Stealth Paymaster:", stealthPaymaster);

//         address implementation = SafeSingletonDeployer.computeAddress(
//             type(StealthAccount).creationCode,
//             abi.encode(
//                 registry,
//                 sourceChainId,
//                 stealthPaymaster
//             ),
//             salt
//         );
//         address factory = SafeSingletonDeployer.computeAddress(
//             type(StealthAccountFactory).creationCode,
//             salt
//         );

//         console2.log("\nComputed addresses...\n");
//         console2.log("StealthAccount:", implementation);
//         console2.log("StealthAccountFactory:", factory);

//         // Deploy contracts
//         console2.log("\nDeploying contracts...\n");
//         address deployedAddress;

//         if (implementation.code.length == 0) {
//             deployedAddress = SafeSingletonDeployer.broadcastDeploy(
//                 deployerPrivateKey,
//                 type(StealthAccount).creationCode,
//                 abi.encode(
//                     registry, 
//                     sourceChainId,
//                     stealthPaymaster
//                 ),
//                 salt
//             );
//             assert(deployedAddress == implementation);

//             console2.log("StealthAccount:", implementation, "(deployed)");
//         } else {
//             console2.log("StealthAccount:", implementation, "(exists)");
//         }

//         if (factory.code.length == 0) {
//             deployedAddress = SafeSingletonDeployer.broadcastDeploy(
//                 deployerPrivateKey,
//                 type(StealthAccountFactory).creationCode,
//                 salt
//             );
//             assert(deployedAddress == factory);

//             console2.log("StealthAccountFactory:", factory, "(deployed)");
//         } else {
//             console2.log("StealthAccountFactory:", factory, "(exists)");
//         }
//     }
// }
