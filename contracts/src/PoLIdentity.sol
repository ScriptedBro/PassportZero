// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IProofVerifier} from "./IProofVerifier.sol";
import {ISoulbound} from "./ISoulbound.sol";
import {IssuerRegistry} from "./IssuerRegistry.sol";

/**
 * @title Proof-of-Life (PoL) Identity Contract
 * @dev Soulbound NFT representing economic identity with tier-based reputation system
 * 
 * Key Features:
 * - Soulbound tokens (non-transferable, EIP-5192 compliant)
 * - Proof-gated minting and tier upgrades
 * - 5-tier reputation system (Basic → Verified → Premium → Enterprise)
 * - Governance-controlled verifier swapping with timelock protection
 * - Soft revoke pattern: tokens remain but become invalid for usage
 * 
 * Revoke Pattern:
 * Uses "soft revoke" - tokens are not burned but marked as revoked.
 * This preserves identity history and auditability while preventing usage.
 * 
 * - Token ownership remains unchanged
 * - Token still exists and can be viewed
 * - ownerToTokenId mapping is CLEARED to allow re-minting
 * - polData[tokenId].revoked = true
 * - hasValidPoL() returns false for revoked tokens
 * - Tier upgrades blocked for revoked tokens
 * - User can mint again after revocation (governance-controlled)
 */

contract PoLIdentity is ERC721, Ownable, ReentrancyGuard, ISoulbound, EIP712 {
    error AlreadyHasPoL(address owner);
    error InvalidProof();
    error NotTokenOwner();
    error TransferNotAllowed();
    error ApprovalNotAllowed();
    error InvalidTier();
    error TierUpgradeFailed();
    error TokenDoesNotExist(uint256 tokenId);
    error TokenAlreadyRevoked(uint256 tokenId);
    error InvalidVerifier(address verifier);
    error VerifierUpdateTimelockNotExpired();
    error InvalidIssuerRegistry(address registry);
    error IssuerNotTrusted(address issuer);
    error AttestationExpired(uint256 expiresAt);
    error AttestationNonceUsed(bytes32 nonce);
    error InvalidAttestationSignature();
    error InvalidAttestationSubject(address expected, address actual);

    enum Tier {
        None,
        Basic,
        Verified,
        Premium,
        Enterprise
    }

    struct PoLData {
        uint128 lastUpgradedAt; // 16 bytes
        uint128 mintedAt;         // 16 bytes  
        uint8 tier;               // 1 byte
        bool revoked;             // 1 byte
        // Total: 32 bytes (1 slot)
    }

    struct Attestation {
        address issuer;
        address subject;
        uint8 tier;
        uint32 activePeriods;
        uint32 totalPeriods;
        uint256 issuedAt;
        uint256 expiresAt;
        bytes32 nonce;
    }

    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "Attestation(address issuer,address subject,uint8 tier,uint32 activePeriods,uint32 totalPeriods,uint256 issuedAt,uint256 expiresAt,bytes32 nonce)"
    );

    IProofVerifier public proofVerifier;
    IssuerRegistry public issuerRegistry;
    uint256 public nextTokenId;
    
    address public pendingVerifier;
    uint256 public verifierUpdateTimelock;
    uint256 public constant DEFAULT_TIMELOCK = 7 days;
    uint256 public verifierUpdateDelay;

    mapping(uint256 => PoLData) private polData;
    mapping(address => uint256) private ownerToTokenId;
    mapping(bytes32 => bool) private usedAttestationNonces;

    event PoLMinted(
        address indexed owner,
        uint256 indexed tokenId,
        Tier tier,
        uint256 timestamp
    );

    event TierUpgraded(
        address indexed owner,
        uint256 indexed tokenId,
        Tier oldTier,
        Tier newTier,
        uint256 timestamp
    );

    event PoLRevoked(
        address indexed owner,
        uint256 indexed tokenId,
        uint256 timestamp
    );

    event VerifierUpdateProposed(
        address indexed oldVerifier,
        address indexed newVerifier,
        uint256 effectiveTime
    );

    event VerifierUpdated(
        address indexed oldVerifier,
        address indexed newVerifier,
        uint256 timestamp
    );

    constructor(address _proofVerifier, address _owner, address _issuerRegistry) 
        ERC721("Proof-of-Life", "PoL")
        EIP712("PoLIdentity", "1")
        Ownable(_owner)
    {
        if (_proofVerifier == address(0)) revert InvalidVerifier(_proofVerifier);
        if (_issuerRegistry == address(0)) revert InvalidIssuerRegistry(_issuerRegistry);
        proofVerifier = IProofVerifier(_proofVerifier);
        issuerRegistry = IssuerRegistry(_issuerRegistry);
        verifierUpdateTimelock = DEFAULT_TIMELOCK;
    }

    /**
     * @dev Mints a new PoL token with proof verification
     * @param proof Zero-knowledge proof data
     * @param publicInputs Public inputs for the proof
     * @param tier Initial tier for the PoL (cannot be None)
     */
    function mintPoL(
        bytes calldata proof,
        bytes32[] calldata publicInputs,
        Tier tier
    ) external nonReentrant {
        if (ownerToTokenId[msg.sender] != 0) revert AlreadyHasPoL(msg.sender);
        if (tier == Tier.None) revert InvalidTier();
        
        if (!proofVerifier.verifyProof(proof, publicInputs)) {
            revert InvalidProof();
        }

        uint256 tokenId = ++nextTokenId;
        
        ownerToTokenId[msg.sender] = tokenId;
        polData[tokenId] = PoLData({
            tier: uint8(tier),
            revoked: false,
            mintedAt: uint128(block.timestamp),
            lastUpgradedAt: uint128(block.timestamp)
        });

        _safeMint(msg.sender, tokenId);
        
        emit PoLMinted(msg.sender, tokenId, tier, block.timestamp);
    }

    /**
     * @dev Mints a new PoL token with an issuer-signed attestation
     * @param att Attestation data signed by a trusted issuer
     * @param signature EIP-712 signature from the issuer
     */
    function mintPoLWithAttestation(
        Attestation calldata att,
        bytes calldata signature
    ) external nonReentrant {
        if (ownerToTokenId[msg.sender] != 0) revert AlreadyHasPoL(msg.sender);
        if (att.tier == uint8(Tier.None)) revert InvalidTier();

        _validateAttestation(att, signature);
        usedAttestationNonces[att.nonce] = true;

        uint256 tokenId = ++nextTokenId;

        ownerToTokenId[msg.sender] = tokenId;
        polData[tokenId] = PoLData({
            tier: att.tier,
            revoked: false,
            mintedAt: uint128(block.timestamp),
            lastUpgradedAt: uint128(block.timestamp)
        });

        _safeMint(msg.sender, tokenId);

        emit PoLMinted(msg.sender, tokenId, Tier(att.tier), block.timestamp);
    }

    /**
     * @dev Upgrades the tier of an existing PoL token with proof verification
     * @param proof Zero-knowledge proof data for tier upgrade
     * @param publicInputs Public inputs for the proof
     * @param newTier New tier to upgrade to (must be higher than current tier)
     */
    function upgradeTier(
        bytes calldata proof,
        bytes32[] calldata publicInputs,
        Tier newTier
    ) external nonReentrant {
        uint256 tokenId = ownerToTokenId[msg.sender];
        if (tokenId == 0) revert NotTokenOwner();
        if (newTier == Tier.None) revert InvalidTier();
        
        PoLData storage data = polData[tokenId];
        if (data.revoked) revert TokenAlreadyRevoked(tokenId);
        if (newTier <= Tier(data.tier)) revert TierUpgradeFailed();
        
        if (!proofVerifier.verifyProof(proof, publicInputs)) {
            revert InvalidProof();
        }

        Tier oldTier = Tier(data.tier);
        data.tier = uint8(newTier);
        data.lastUpgradedAt = uint128(block.timestamp);

        emit TierUpgraded(msg.sender, tokenId, oldTier, newTier, block.timestamp);
    }

    /**
     * @dev Upgrades the tier of an existing PoL token with an issuer-signed attestation
     * @param att Attestation data signed by a trusted issuer
     * @param signature EIP-712 signature from the issuer
     */
    function upgradeTierWithAttestation(
        Attestation calldata att,
        bytes calldata signature
    ) external nonReentrant {
        uint256 tokenId = ownerToTokenId[msg.sender];
        if (tokenId == 0) revert NotTokenOwner();
        if (att.tier == uint8(Tier.None)) revert InvalidTier();

        PoLData storage data = polData[tokenId];
        if (data.revoked) revert TokenAlreadyRevoked(tokenId);
        if (att.tier <= data.tier) revert TierUpgradeFailed();

        _validateAttestation(att, signature);
        usedAttestationNonces[att.nonce] = true;

        Tier oldTier = Tier(data.tier);
        data.tier = att.tier;
        data.lastUpgradedAt = uint128(block.timestamp);

        emit TierUpgraded(msg.sender, tokenId, oldTier, Tier(att.tier), block.timestamp);
    }

    /**
     * @dev Revokes a PoL token, making it invalid for usage (soft revoke)
     * 
     * IMPORTANT: This implements a SOFT REVOKE pattern:
     * - Token is NOT burned and ownership remains unchanged
     * - Token still exists and can be viewed/transferred (if transfer restrictions were lifted)
     * - ownerToTokenId mapping is CLEARED to allow re-minting
     * - Token becomes invalid for all PoL operations (upgrades, etc.)
     * - hasValidPoL() will return false for revoked tokens
     * - User can mint again after revocation (governance-controlled)
     * 
     * Rationale:
     * - Preserves complete identity history and audit trail
     * - Allows potential future reinstatement if needed
     * - Maintains data integrity for historical analysis
     * - Complies with regulatory requirements for record keeping
     * - Provides flexibility for governance decisions
     * 
     * @param tokenId The ID of the PoL token to revoke
     */
    function revokePoL(uint256 tokenId) external onlyOwner {
        if (!_exists(tokenId)) revert TokenDoesNotExist(tokenId);
        
        PoLData storage data = polData[tokenId];
        if (data.revoked) revert TokenAlreadyRevoked(tokenId);
        
        data.revoked = true;
        address owner = ownerOf(tokenId);
        
        // Clear ownerToTokenId to allow re-minting
        delete ownerToTokenId[owner];
        
        emit PoLRevoked(owner, tokenId, block.timestamp);
    }

    /**
     * @dev Returns the tier of a PoL token
     * @param tokenId The token ID to query
     * @return tier The current tier of the token
     */
    function getTier(uint256 tokenId) external view returns (Tier) {
        if (!_exists(tokenId)) revert TokenDoesNotExist(tokenId);
        return Tier(polData[tokenId].tier);
    }

    /**
     * @dev Checks if a PoL token has been revoked (soft revoke)
     * @param tokenId The token ID to check
     * @return revoked True if the token is revoked, false otherwise
     */
    function isRevoked(uint256 tokenId) external view returns (bool) {
        if (!_exists(tokenId)) revert TokenDoesNotExist(tokenId);
        return polData[tokenId].revoked;
    }

    /**
     * @dev Returns complete PoL data for a token
     * @param tokenId The token ID to query
     * @return data Complete PoLData struct including revocation status
     */
    function getPoLData(uint256 tokenId) external view returns (PoLData memory) {
        if (!_exists(tokenId)) revert TokenDoesNotExist(tokenId);
        return polData[tokenId];
    }

    /**
     * @dev Checks if an address has a valid (non-revoked) PoL token
     * 
     * This is the primary method to check if a PoL is currently valid.
     * Returns false for addresses with no PoL or with revoked PoL tokens.
     * 
     * @param owner The address to check
     * @return valid True if the owner has a valid (non-revoked) PoL, false otherwise
     */
    function hasValidPoL(address owner) external view returns (bool) {
        uint256 tokenId = ownerToTokenId[owner];
        if (tokenId == 0) return false;
        return !polData[tokenId].revoked;
    }

    function proposeVerifierUpdate(address _newVerifier) external onlyOwner {
        if (_newVerifier == address(0)) revert InvalidVerifier(_newVerifier);
        if (_newVerifier == address(proofVerifier)) revert InvalidVerifier(_newVerifier);
        
        pendingVerifier = _newVerifier;
        verifierUpdateDelay = block.timestamp + verifierUpdateTimelock;
        
        emit VerifierUpdateProposed(
            address(proofVerifier),
            _newVerifier,
            verifierUpdateDelay
        );
    }

    function executeVerifierUpdate() external onlyOwner {
        if (pendingVerifier == address(0)) revert InvalidVerifier(pendingVerifier);
        if (block.timestamp < verifierUpdateDelay) revert VerifierUpdateTimelockNotExpired();
        
        address oldVerifier = address(proofVerifier);
        proofVerifier = IProofVerifier(pendingVerifier);
        
        emit VerifierUpdated(oldVerifier, pendingVerifier, block.timestamp);
        
        pendingVerifier = address(0);
        verifierUpdateDelay = 0;
    }

    function cancelVerifierUpdate() external onlyOwner {
        if (pendingVerifier == address(0)) revert InvalidVerifier(pendingVerifier);
        
        pendingVerifier = address(0);
        verifierUpdateDelay = 0;
        
        emit VerifierUpdateProposed(
            address(proofVerifier),
            address(0),
            0
        );
    }

    function setVerifierUpdateTimelock(uint256 _newTimelock) external onlyOwner {
        verifierUpdateTimelock = _newTimelock;
    }

    function getVerifierUpdateStatus() external view returns (
        address currentVerifier,
        address pendingVerifier_,
        uint256 updateTime,
        bool timelockExpired
    ) {
        return (
            address(proofVerifier),
            pendingVerifier,
            verifierUpdateDelay,
            pendingVerifier != address(0) && block.timestamp >= verifierUpdateDelay
        );
    }

    function _exists(uint256 tokenId) internal view returns (bool) {
        return tokenId != 0 && tokenId <= nextTokenId && _ownerOf(tokenId) != address(0);
    }

    function _validateAttestation(
        Attestation calldata att,
        bytes calldata signature
    ) internal view {
        if (!issuerRegistry.isTrustedIssuer(att.issuer)) revert IssuerNotTrusted(att.issuer);
        if (att.subject != msg.sender) revert InvalidAttestationSubject(att.subject, msg.sender);
        if (att.expiresAt < block.timestamp) revert AttestationExpired(att.expiresAt);
        if (usedAttestationNonces[att.nonce]) revert AttestationNonceUsed(att.nonce);

        bytes32 structHash = keccak256(
            abi.encode(
                ATTESTATION_TYPEHASH,
                att.issuer,
                att.subject,
                att.tier,
                att.activePeriods,
                att.totalPeriods,
                att.issuedAt,
                att.expiresAt,
                att.nonce
            )
        );
        bytes32 digest = _hashTypedDataV4(structHash);
        address recovered = ECDSA.recover(digest, signature);
        if (recovered != att.issuer) revert InvalidAttestationSignature();
    }

    function transferFrom(address, address, uint256) public pure override {
        revert TransferNotAllowed();
    }

    function safeTransferFrom(address, address, uint256, bytes memory) public pure override {
        revert TransferNotAllowed();
    }

    function approve(address, uint256) public pure override {
        revert ApprovalNotAllowed();
    }

    function setApprovalForAll(address, bool) public pure override {
        revert ApprovalNotAllowed();
    }

    function getApproved(uint256) public pure override returns (address) {
        return address(0);
    }

    function isApprovedForAll(address, address) public pure override returns (bool) {
        return false;
    }

    function locked(uint256 tokenId) external view returns (bool) {
        if (!_exists(tokenId)) revert TokenDoesNotExist(tokenId);
        return true;
    }

    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return
            interfaceId == type(ISoulbound).interfaceId ||
            super.supportsInterface(interfaceId);
    }
}
