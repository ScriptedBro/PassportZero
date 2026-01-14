// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {PoLIdentity} from "../src/PoLIdentity.sol";
import {MockProofVerifier} from "../src/MockProofVerifier.sol";
import {IssuerRegistry} from "../src/IssuerRegistry.sol";

contract PoLIdentityAttestationTest is Test {
    bytes32 private constant ATTESTATION_TYPEHASH = keccak256(
        "Attestation(address issuer,address subject,uint8 tier,uint32 activePeriods,uint32 totalPeriods,uint256 issuedAt,uint256 expiresAt,bytes32 nonce)"
    );
    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    PoLIdentity public polIdentity;
    IssuerRegistry public issuerRegistry;
    MockProofVerifier public mockVerifier;

    address public owner = address(0x1);
    address public user = address(0x2);
    uint256 public issuerKey = 0xA11CE;
    address public issuer;

    function setUp() public {
        vm.startPrank(owner);
        mockVerifier = new MockProofVerifier();
        issuerRegistry = new IssuerRegistry(owner);
        polIdentity = new PoLIdentity(address(mockVerifier), owner, address(issuerRegistry));
        vm.stopPrank();
        issuer = vm.addr(issuerKey);
    }

    function test_trustedIssuerMintSucceeds() public {
        vm.prank(owner);
        issuerRegistry.addIssuer(issuer);

        PoLIdentity.Attestation memory att = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Basic),
            block.timestamp,
            block.timestamp + 1 days,
            keccak256("mint-nonce")
        );
        bytes memory signature = _signAttestation(att, issuerKey);

        vm.prank(user);
        polIdentity.mintPoLWithAttestation(att, signature);

        assertEq(polIdentity.ownerOf(1), user);
        assertEq(uint256(polIdentity.getTier(1)), uint256(PoLIdentity.Tier.Basic));
    }

    function test_untrustedIssuerMintFails() public {
        PoLIdentity.Attestation memory att = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Basic),
            block.timestamp,
            block.timestamp + 1 days,
            keccak256("untrusted-nonce")
        );
        bytes memory signature = _signAttestation(att, issuerKey);

        vm.prank(user);
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.IssuerNotTrusted.selector, issuer));
        polIdentity.mintPoLWithAttestation(att, signature);
    }

    function test_signatureTamperingFails() public {
        vm.prank(owner);
        issuerRegistry.addIssuer(issuer);

        PoLIdentity.Attestation memory att = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Basic),
            block.timestamp,
            block.timestamp + 1 days,
            keccak256("sig-nonce")
        );
        bytes memory signature = _signAttestation(att, issuerKey);

        att.tier = uint8(PoLIdentity.Tier.Verified);

        vm.prank(user);
        vm.expectRevert(PoLIdentity.InvalidAttestationSignature.selector);
        polIdentity.mintPoLWithAttestation(att, signature);
    }

    function test_nonceReuseFails() public {
        vm.prank(owner);
        issuerRegistry.addIssuer(issuer);

        bytes32 nonce = keccak256("reuse-nonce");
        PoLIdentity.Attestation memory mintAtt = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Basic),
            block.timestamp,
            block.timestamp + 1 days,
            nonce
        );
        bytes memory mintSignature = _signAttestation(mintAtt, issuerKey);

        vm.prank(user);
        polIdentity.mintPoLWithAttestation(mintAtt, mintSignature);

        PoLIdentity.Attestation memory upgradeAtt = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Verified),
            block.timestamp,
            block.timestamp + 1 days,
            nonce
        );
        bytes memory upgradeSignature = _signAttestation(upgradeAtt, issuerKey);

        vm.prank(user);
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.AttestationNonceUsed.selector, nonce));
        polIdentity.upgradeTierWithAttestation(upgradeAtt, upgradeSignature);
    }

    function test_expiredAttestationFails() public {
        vm.prank(owner);
        issuerRegistry.addIssuer(issuer);

        PoLIdentity.Attestation memory att = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Basic),
            block.timestamp - 2 days,
            block.timestamp - 1 days,
            keccak256("expired-nonce")
        );
        bytes memory signature = _signAttestation(att, issuerKey);

        vm.prank(user);
        vm.expectRevert(abi.encodeWithSelector(PoLIdentity.AttestationExpired.selector, att.expiresAt));
        polIdentity.mintPoLWithAttestation(att, signature);
    }

    function test_tierDowngradeFails() public {
        vm.prank(owner);
        issuerRegistry.addIssuer(issuer);

        PoLIdentity.Attestation memory mintAtt = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Verified),
            block.timestamp,
            block.timestamp + 1 days,
            keccak256("downgrade-mint")
        );
        bytes memory mintSignature = _signAttestation(mintAtt, issuerKey);

        vm.prank(user);
        polIdentity.mintPoLWithAttestation(mintAtt, mintSignature);

        PoLIdentity.Attestation memory upgradeAtt = _buildAttestation(
            issuer,
            user,
            uint8(PoLIdentity.Tier.Basic),
            block.timestamp,
            block.timestamp + 1 days,
            keccak256("downgrade-upgrade")
        );
        bytes memory upgradeSignature = _signAttestation(upgradeAtt, issuerKey);

        vm.prank(user);
        vm.expectRevert(PoLIdentity.TierUpgradeFailed.selector);
        polIdentity.upgradeTierWithAttestation(upgradeAtt, upgradeSignature);
    }

    function _buildAttestation(
        address attIssuer,
        address subject,
        uint8 tier,
        uint256 issuedAt,
        uint256 expiresAt,
        bytes32 nonce
    ) internal pure returns (PoLIdentity.Attestation memory) {
        return PoLIdentity.Attestation({
            issuer: attIssuer,
            subject: subject,
            tier: tier,
            activePeriods: 10,
            totalPeriods: 12,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            nonce: nonce
        });
    }

    function _signAttestation(
        PoLIdentity.Attestation memory att,
        uint256 signingKey
    ) internal view returns (bytes memory) {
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
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", _domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signingKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _domainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("PoLIdentity")),
                keccak256(bytes("1")),
                block.chainid,
                address(polIdentity)
            )
        );
    }
}
