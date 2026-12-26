// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IERC165, IQuorumVerifier} from "../interfaces/IQuorumVerifier.sol";
import {ISlhDsaVerifier} from "./ISlhDsaVerifier.sol";

/// @notice Standalone vendored ERC-8569 direct SLH-DSA-SHA2-128s quorum verifier (k = 1..4).
/// @dev Unaudited research example matching glaux-eth/pq-stark-prover DirectSlhQuorumErc8569Verifier.
///      Proof layout: bytes32 actionHash || k sorted records:
///      uint8 index || bytes32 publicKey || bytes32[7] siblings (leaf to root) || bytes signature (7,856 B).
contract DirectSlhQuorumErc8569Verifier is IQuorumVerifier {
    bytes1 public constant LEAF_TAG = 0x00;
    bytes32 public constant ACTION_TAG = keccak256("glaux.quorum.direct.action.v1");
    uint256 public constant MAX_THRESHOLD = 4;
    uint256 public constant ROSTER_SIZE = 128;
    uint256 public constant SIGNATURE_BYTES = 7856;
    uint256 public constant SIGNATURE_OFFSET = 1 + 32 + 7 * 32;
    uint256 public constant RECORD_BYTES = SIGNATURE_OFFSET + SIGNATURE_BYTES;

    address public immutable SELF;
    ISlhDsaVerifier public immutable verifier;
    bytes32 public immutable verifierCodeHash;

    error InvalidVerifier();

    constructor(ISlhDsaVerifier verifier_) {
        address target = address(verifier_);
        uint256 size = target.code.length;
        if (size == 0 || (size >= 2 && bytes2(target.code) == hex"ef01")) revert InvalidVerifier();
        SELF = address(this);
        verifierCodeHash = target.codehash;
        verifier = verifier_;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    function actionDigestFor(bytes32 rosterRoot, uint256 policy, bytes32 actionHash) public pure returns (bytes32) {
        return keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash));
    }

    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF) return false;
        uint256 k = _threshold(policy);
        if (k == 0 || proof.length != 32 + k * RECORD_BYTES) return false;
        if (actionDigestFor(rosterRoot, policy, bytes32(proof[:32])) != actionDigest) return false;
        bytes calldata records = proof[32:];
        return _checkRoster(rosterRoot, records) && _checkSignatures(actionDigest, records);
    }

    function _threshold(uint256 policy) private pure returns (uint256 k) {
        if (_capacity(policy) == 0 || ((policy >> 240) & type(uint8).max) != 0) return 0;
        k = (policy >> 160) & type(uint32).max;
        if (k > MAX_THRESHOLD) return 0;
    }

    function _capacity(uint256 policy) private pure returns (uint256) {
        uint256 mode = (policy >> 240) & type(uint8).max;
        if (policy >> 248 != 1 || mode > 1 || ((policy >> 232) & type(uint8).max) != 7) return 0;
        uint256 c = (policy >> 224) & type(uint8).max;
        if (c != 16 && c != 64 && c != 128) return 0;
        if (((policy >> 192) & type(uint32).max) != 0) return 0;
        uint256 threshold = (policy >> 160) & type(uint32).max;
        if (threshold == 0 || (mode == 0 && threshold > c)) return 0;
        uint256 ep = (policy >> 96) & type(uint64).max;
        if (ep == 0 || (policy & type(uint96).max) != 0) return 0;
        return c;
    }

    function _checkRoster(bytes32 rosterRoot, bytes calldata proof) private pure returns (bool) {
        uint256 nextIndex;
        for (uint256 offset; offset < proof.length; offset += RECORD_BYTES) {
            uint256 index = uint8(proof[offset]);
            if (index < nextIndex || index >= ROSTER_SIZE) return false;
            nextIndex = index + 1;
            if (_root(index, proof[offset + 1:offset + SIGNATURE_OFFSET]) != rosterRoot) return false;
            for (uint256 previous; previous < offset; previous += RECORD_BYTES) {
                if (_publicKey(proof, previous) == _publicKey(proof, offset)) return false;
            }
        }
        return true;
    }

    function _checkSignatures(bytes32 actionDigest, bytes calldata proof) private view returns (bool) {
        bytes memory message = abi.encodePacked(actionDigest);
        address target = address(verifier);
        if (target.codehash != verifierCodeHash) return false;
        for (uint256 offset; offset < proof.length; offset += RECORD_BYTES) {
            bytes calldata key = proof[offset + 1:offset + 33];
            bytes calldata signature = proof[offset + SIGNATURE_OFFSET:offset + RECORD_BYTES];
            bytes memory input = abi.encodeCall(ISlhDsaVerifier.verifyPure, (key, bytes(""), message, signature));
            bool valid;
            assembly ("memory-safe") {
                let ok := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
                valid := and(and(ok, eq(returndatasize(), 32)), eq(mload(0), 1))
            }
            if (!valid) return false;
        }
        return true;
    }

    function _publicKey(bytes calldata proof, uint256 offset) private pure returns (bytes32) {
        return bytes32(proof[offset + 1:offset + 33]);
    }

    function _root(uint256 index, bytes calldata member) private pure returns (bytes32 node) {
        node = keccak256(abi.encodePacked(LEAF_TAG, bytes32(member[:32])));
        for (uint256 at = 32; at < member.length; at += 32) {
            bytes32 sibling = bytes32(member[at:at + 32]);
            node = (index & 1) == 0 ? keccak256(abi.encode(node, sibling)) : keccak256(abi.encode(sibling, node));
            index >>= 1;
        }
    }
}
