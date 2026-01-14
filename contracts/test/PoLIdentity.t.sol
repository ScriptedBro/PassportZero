// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {PoLIdentity} from "../src/PoLIdentity.sol";
import {MockProofVerifier} from "../src/MockProofVerifier.sol";
import {ISoulbound} from "../src/ISoulbound.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";

contract PoLIdentityTest is Test {
    PoLIdentity public polIdentity;
    MockProofVerifier public mockVerifier;
    IssuerRegistry public issuerRegistry;
    
    address public owner = address(0x1);
    address public user1 = address(0x2);
    address public user2 = address(0x3);
    address public newVerifier = address(0x4);
    
    bytes32 public validProofHash = keccak256("valid_proof");
    bytes public validProof = abi.encodePacked("valid_proof");
    bytes32[] public emptyPublicInputs;

    function setUp() public {
        vm.startPrank(owner);
        mockVerifier = new MockProofVerifier();
        issuerRegistry = new IssuerRegistry(owner);
        polIdentity = new PoLIdentity(address(mockVerifier), owner, address(issuerRegistry));
        mockVerifier.allowProof(validProofHash);
        vm.stopPrank();
    }

    function test_successfulMintWithValidProof() public {
        vm.startPrank(user1);
        
        vm.expectEmit(true, true, true, true);
        emit PoLIdentity.PoLMinted(user1, 1, PoLIdentity.Tier.Basic, block.timestamp);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        assertEq(polIdentity.ownerOf(1), user1);
        assertEq(uint256(polIdentity.getTier(1)), uint256(PoLIdentity.Tier.Basic));
        assertTrue(polIdentity.hasValidPoL(user1));
        
        vm.stopPrank();
    }

    function test_mintFailsWithInvalidProof() public {
        bytes memory invalidProof = abi.encodePacked("invalid_proof");
        
        vm.startPrank(user1);
        
        vm.expectRevert(PoLIdentity.InvalidProof.selector);
        polIdentity.mintPoL(invalidProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.stopPrank();
    }

    function test_onePoLPerAddressEnforced() public {
        vm.startPrank(user1);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.AlreadyHasPoL.selector, user1));
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Verified);
        
        vm.stopPrank();
    }

    function test_transferReverts() public {
        vm.startPrank(user1);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.expectRevert(PoLIdentity.TransferNotAllowed.selector);
        polIdentity.transferFrom(user1, user2, 1);
        
        vm.expectRevert(PoLIdentity.TransferNotAllowed.selector);
        polIdentity.safeTransferFrom(user1, user2, 1);
        
        vm.stopPrank();
    }

    function test_approvalReverts() public {
        vm.startPrank(user1);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.expectRevert(PoLIdentity.ApprovalNotAllowed.selector);
        polIdentity.approve(user2, 1);
        
        vm.expectRevert(PoLIdentity.ApprovalNotAllowed.selector);
        polIdentity.setApprovalForAll(user2, true);
        
        vm.stopPrank();
    }

    function test_tierUpgradeOnlyWithValidProof() public {
        bytes32 upgradeProofHash = keccak256("upgrade_proof");
        bytes memory upgradeProof = abi.encodePacked("upgrade_proof");
        
        vm.startPrank(owner);
        mockVerifier.allowProof(upgradeProofHash);
        vm.stopPrank();
        
        vm.startPrank(user1);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.expectEmit(true, true, true, true);
        emit PoLIdentity.TierUpgraded(user1, 1, PoLIdentity.Tier.Basic, PoLIdentity.Tier.Verified, block.timestamp);
        
        polIdentity.upgradeTier(upgradeProof, emptyPublicInputs, PoLIdentity.Tier.Verified);
        
        assertEq(uint256(polIdentity.getTier(1)), uint256(PoLIdentity.Tier.Verified));
        
        vm.stopPrank();
    }

    function test_tierUpgradeFailsWithInvalidProof() public {
        bytes memory invalidProof = abi.encodePacked("invalid_upgrade");
        
        vm.startPrank(user1);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.expectRevert(PoLIdentity.InvalidProof.selector);
        polIdentity.upgradeTier(invalidProof, emptyPublicInputs, PoLIdentity.Tier.Verified);
        
        vm.stopPrank();
    }

    function test_tierUpgradeFailsForLowerTier() public {
        bytes32 upgradeProofHash = keccak256("upgrade_proof");
        bytes memory upgradeProof = abi.encodePacked("upgrade_proof");
        
        vm.startPrank(owner);
        mockVerifier.allowProof(upgradeProofHash);
        vm.stopPrank();
        
        vm.startPrank(user1);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Verified);
        
        vm.expectRevert(PoLIdentity.TierUpgradeFailed.selector);
        polIdentity.upgradeTier(upgradeProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.stopPrank();
    }

    function test_revocationLogic() public {
        vm.startPrank(user1);
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        vm.stopPrank();
        
        vm.startPrank(owner);
        
        vm.expectEmit(true, true, true, true);
        emit PoLIdentity.PoLRevoked(user1, 1, block.timestamp);
        
        polIdentity.revokePoL(1);
        
        assertTrue(polIdentity.isRevoked(1));
        assertFalse(polIdentity.hasValidPoL(user1));
        
        vm.stopPrank();
    }

    function test_revocationFailsForNonOwner() public {
        vm.startPrank(user1);
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        vm.stopPrank();
        
        vm.startPrank(user2);
        
        vm.expectRevert();
        polIdentity.revokePoL(1);
        
        vm.stopPrank();
    }

    function test_upgradeFailsForRevokedPoL() public {
        bytes32 upgradeProofHash = keccak256("upgrade_proof");
        bytes memory upgradeProof = abi.encodePacked("upgrade_proof");
        
        vm.startPrank(owner);
        mockVerifier.allowProof(upgradeProofHash);
        vm.stopPrank();
        
        vm.startPrank(user1);
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        vm.stopPrank();
        
        vm.startPrank(owner);
        polIdentity.revokePoL(1);
        vm.stopPrank();
        
        vm.startPrank(user1);
        
        // After revoke, user can't upgrade because ownerToTokenId is cleared
        vm.expectRevert(PoLIdentity.NotTokenOwner.selector);
        polIdentity.upgradeTier(upgradeProof, emptyPublicInputs, PoLIdentity.Tier.Verified);
        
        vm.stopPrank();
    }

    function test_eventEmission() public {
        vm.startPrank(user1);
        
        vm.expectEmit(true, true, true, true);
        emit PoLIdentity.PoLMinted(user1, 1, PoLIdentity.Tier.Basic, block.timestamp);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        vm.stopPrank();
    }

    function test_invalidTierReverts() public {
        vm.startPrank(user1);
        
        vm.expectRevert(PoLIdentity.InvalidTier.selector);
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.None);
        
        vm.stopPrank();
    }

    function test_verifierUpdateProposal() public {
        vm.startPrank(owner);
        
        vm.expectEmit(true, true, true, true);
        emit PoLIdentity.VerifierUpdateProposed(
            address(mockVerifier),
            newVerifier,
            block.timestamp + 7 days
        );
        
        polIdentity.proposeVerifierUpdate(newVerifier);
        
        (address currentVerifier, address pendingVerifier_, uint256 updateTime, bool timelockExpired) = 
            polIdentity.getVerifierUpdateStatus();
        
        assertEq(currentVerifier, address(mockVerifier));
        assertEq(pendingVerifier_, newVerifier);
        assertEq(updateTime, block.timestamp + 7 days);
        assertFalse(timelockExpired);
        
        vm.stopPrank();
    }

    function test_verifierUpdateExecution() public {
        vm.startPrank(owner);
        
        polIdentity.proposeVerifierUpdate(newVerifier);
        
        vm.warp(block.timestamp + 7 days);
        
        vm.expectEmit(true, true, true, true);
        emit PoLIdentity.VerifierUpdated(
            address(mockVerifier),
            newVerifier,
            block.timestamp
        );
        
        polIdentity.executeVerifierUpdate();
        
        (address currentVerifier, address pendingVerifier_, uint256 updateTime, bool timelockExpired) = 
            polIdentity.getVerifierUpdateStatus();
        
        assertEq(currentVerifier, newVerifier);
        assertEq(pendingVerifier_, address(0));
        assertEq(updateTime, 0);
        assertFalse(timelockExpired);
        
        vm.stopPrank();
    }

    function test_verifierUpdateFailsBeforeTimelock() public {
        vm.startPrank(owner);
        
        polIdentity.proposeVerifierUpdate(newVerifier);
        
        vm.expectRevert(PoLIdentity.VerifierUpdateTimelockNotExpired.selector);
        polIdentity.executeVerifierUpdate();
        
        vm.stopPrank();
    }

    function test_verifierUpdateCancellation() public {
        vm.startPrank(owner);
        
        polIdentity.proposeVerifierUpdate(newVerifier);
        
        vm.expectEmit(true, true, true, true);
        emit PoLIdentity.VerifierUpdateProposed(
            address(mockVerifier),
            address(0),
            0
        );
        
        polIdentity.cancelVerifierUpdate();
        
        (address currentVerifier, address pendingVerifier_, uint256 updateTime, bool timelockExpired) = 
            polIdentity.getVerifierUpdateStatus();
        
        assertEq(currentVerifier, address(mockVerifier));
        assertEq(pendingVerifier_, address(0));
        assertEq(updateTime, 0);
        assertFalse(timelockExpired);
        
        vm.stopPrank();
    }

    function test_verifierUpdateFailsForNonOwner() public {
        vm.startPrank(user1);
        
        vm.expectRevert();
        polIdentity.proposeVerifierUpdate(newVerifier);
        
        vm.expectRevert();
        polIdentity.executeVerifierUpdate();
        
        vm.expectRevert();
        polIdentity.cancelVerifierUpdate();
        
        vm.stopPrank();
    }

    function test_verifierUpdateFailsForZeroAddress() public {
        vm.startPrank(owner);
        
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.InvalidVerifier.selector, address(0)));
        polIdentity.proposeVerifierUpdate(address(0));
        
        vm.stopPrank();
    }

    function test_verifierUpdateFailsForSameVerifier() public {
        vm.startPrank(owner);
        
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.InvalidVerifier.selector, address(mockVerifier)));
        polIdentity.proposeVerifierUpdate(address(mockVerifier));
        
        vm.stopPrank();
    }

    function test_setVerifierUpdateTimelock() public {
        vm.startPrank(owner);
        
        uint256 newTimelock = 3 days;
        polIdentity.setVerifierUpdateTimelock(newTimelock);
        
        assertEq(polIdentity.verifierUpdateTimelock(), newTimelock);
        
        vm.stopPrank();
    }

    function test_verifierUpdateWithNewVerifierWorks() public {
        vm.startPrank(owner);
        MockProofVerifier newMockVerifier = new MockProofVerifier();
        bytes32 newProofHash = keccak256("new_proof");
        bytes memory newProof = abi.encodePacked("new_proof");
        
        newMockVerifier.allowProof(newProofHash);
        polIdentity.proposeVerifierUpdate(address(newMockVerifier));
        vm.warp(block.timestamp + 7 days);
        polIdentity.executeVerifierUpdate();
        vm.stopPrank();
        
        vm.startPrank(user1);
        
        vm.expectRevert(PoLIdentity.InvalidProof.selector);
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        polIdentity.mintPoL(newProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        assertEq(polIdentity.ownerOf(1), user1);
        assertEq(uint256(polIdentity.getTier(1)), uint256(PoLIdentity.Tier.Basic));
        
        vm.stopPrank();
    }

    function test_nonOwnerCannotUpgrade() public {
        vm.startPrank(user2);
        
        vm.expectRevert(PoLIdentity.NotTokenOwner.selector);
        polIdentity.upgradeTier(validProof, emptyPublicInputs, PoLIdentity.Tier.Verified);
        
        vm.stopPrank();
    }

    function test_eip5192_lockedFunction() public {
        vm.startPrank(user1);
        
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        assertTrue(polIdentity.locked(1));
        
        vm.stopPrank();
    }

    function test_eip5192_lockedFailsForNonExistentToken() public {
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.TokenDoesNotExist.selector, 999));
        polIdentity.locked(999);
    }

    function test_eip5192_supportsInterface() public {
        assertTrue(polIdentity.supportsInterface(type(ISoulbound).interfaceId));
        assertTrue(polIdentity.supportsInterface(type(IERC721).interfaceId));
        assertFalse(polIdentity.supportsInterface(0x00000000));
    }

    function test_reMintAfterRevoke() public {
        vm.startPrank(user1);
        
        // Initial mint
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        assertEq(polIdentity.ownerOf(1), user1);
        assertTrue(polIdentity.hasValidPoL(user1));
        
        vm.stopPrank();
        
        // Revoke the token
        vm.startPrank(owner);
        polIdentity.revokePoL(1);
        vm.stopPrank();
        
        // Check token is revoked but still exists
        assertTrue(polIdentity.isRevoked(1));
        assertFalse(polIdentity.hasValidPoL(user1));
        assertEq(polIdentity.ownerOf(1), user1); // Ownership unchanged
        
        // User should be able to mint again
        vm.startPrank(user1);
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        
        // New token should be valid
        assertEq(polIdentity.ownerOf(2), user1);
        assertTrue(polIdentity.hasValidPoL(user1));
        assertEq(uint256(polIdentity.getTier(2)), uint256(PoLIdentity.Tier.Basic));
        
        // Old token should still be revoked
        assertTrue(polIdentity.isRevoked(1));
        
        vm.stopPrank();
    }

    function test_cannotRevokeAlreadyRevokedToken() public {
        vm.startPrank(user1);
        polIdentity.mintPoL(validProof, emptyPublicInputs, PoLIdentity.Tier.Basic);
        vm.stopPrank();
        
        vm.startPrank(owner);
        polIdentity.revokePoL(1);
        
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.TokenAlreadyRevoked.selector, 1));
        polIdentity.revokePoL(1);
        
        vm.stopPrank();
    }
}
