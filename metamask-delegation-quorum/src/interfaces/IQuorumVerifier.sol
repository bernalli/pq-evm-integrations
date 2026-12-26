// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @notice ERC-8569 post-quantum quorum verifier interface (selector and ERC-165 ID `0xcf61b5e4`).
interface IQuorumVerifier is IERC165 {
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        returns (bool);
}
