// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IProofVerifier} from "./IProofVerifier.sol";

/**
 * @title Mock Proof Verifier for Testing
 * @dev Implements IProofVerifier with owner-controlled proof management
 * Only the contract owner can allow or disallow specific proofs
 */
contract MockProofVerifier is IProofVerifier, Ownable {
    mapping(bytes32 => bool) public allowedProofs;
    
    event ProofAllowed(bytes32 indexed proofHash);
    event ProofDisallowed(bytes32 indexed proofHash);
    
    constructor() Ownable(msg.sender) {}
    
    /**
     * @dev Allows a specific proof hash to be considered valid
     * Only callable by the contract owner
     * @param proofHash The keccak256 hash of the proof data
     */
    function allowProof(bytes32 proofHash) external onlyOwner {
        allowedProofs[proofHash] = true;
        emit ProofAllowed(proofHash);
    }
    
    /**
     * @dev Disallows a specific proof hash
     * Only callable by the contract owner
     * @param proofHash The keccak256 hash of the proof data
     */
    function disallowProof(bytes32 proofHash) external onlyOwner {
        allowedProofs[proofHash] = false;
        emit ProofDisallowed(proofHash);
    }
    
    /**
     * @dev Verifies if a proof is valid based on the allowedProofs mapping
     * @param proof The proof data to verify
     * @return valid True if the proof hash is allowed, false otherwise
     */
    function verifyProof(bytes calldata proof, bytes32[] calldata) external view returns (bool) {
        bytes32 proofHash = keccak256(proof);
        return allowedProofs[proofHash];
    }
}
