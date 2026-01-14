// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title EIP-5192 Soulbound Token Interface
/// @dev Interface for soulbound tokens as defined in EIP-5192
interface ISoulbound {
    /// @notice Returns whether the token is locked (soulbound)
    /// @param tokenId The token identifier
    /// @return locked Whether the token is locked
    function locked(uint256 tokenId) external view returns (bool);
}
