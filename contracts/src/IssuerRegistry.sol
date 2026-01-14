// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract IssuerRegistry is Ownable {
    error InvalidIssuer(address issuer);

    mapping(address => bool) private trustedIssuers;

    event IssuerAdded(address indexed issuer);
    event IssuerRemoved(address indexed issuer);

    constructor(address owner) Ownable(owner) {}

    function addIssuer(address issuer) external onlyOwner {
        if (issuer == address(0)) revert InvalidIssuer(issuer);
        trustedIssuers[issuer] = true;
        emit IssuerAdded(issuer);
    }

    function removeIssuer(address issuer) external onlyOwner {
        if (issuer == address(0)) revert InvalidIssuer(issuer);
        trustedIssuers[issuer] = false;
        emit IssuerRemoved(issuer);
    }

    function isTrustedIssuer(address issuer) external view returns (bool) {
        return trustedIssuers[issuer];
    }
}
