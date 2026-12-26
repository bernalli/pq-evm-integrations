// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ICaveatEnforcer, ModeCode} from "./interfaces/ICaveatEnforcer.sol";
import {IERC165, IQuorumVerifier} from "./interfaces/IQuorumVerifier.sol";

/// @title SlhQuorumCaveatEnforcer
/// @notice MetaMask Delegation Framework `ICaveatEnforcer` gating single default-mode delegated
///         execution with an ERC-8569 (`IQuorumVerifier`, selector `0xcf61b5e4`) post-quantum
///         quorum proof under the `glaux.quorum.direct.action.v1` action-digest domain.
/// @dev Binds every approval to:
///        actionHash   = keccak256(abi.encode(block.chainid, address(this), delegationHash, target, value, callData))
///        actionDigest = keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash))
///      Security invariants:
///      - Enforces canonical `ModeCode.unwrap(_mode) == bytes32(0)` (`CALLTYPE_SINGLE | EXECTYPE_DEFAULT`
///        with zero mode selector/payload), rejecting batch/delegate modes and `EXECTYPE_TRY` (`0x0001...`)
///        so a downstream target revert inside `DelegationManager` rolls back `usedDigests[actionDigest]`
///        atomically instead of silently burning the nullifier.
///      - Tracks consumed `actionDigest` nullifiers to prevent proof replay and restricts `beforeHook`
///        exclusively to the pinned `DELEGATION_MANAGER` so third parties cannot grief nullifiers.
///      - Single-use per `(delegationHash, target, value, callData)`: `actionHash` intentionally has no
///        separate approval salt/nonce or validity window, so a given `delegationHash` can authorize each
///        exact `(target, value, callData)` tuple at most once (repeating an identical call requires a
///        fresh delegation hash).
contract SlhQuorumCaveatEnforcer is ICaveatEnforcer {
    bytes32 public constant MODE_SINGLE_DEFAULT = bytes32(0);
    bytes4 public constant VERIFY_QUORUM_SELECTOR = 0xcf61b5e4;
    bytes32 public constant ACTION_TAG = keccak256("glaux.quorum.direct.action.v1");

    address private immutable SELF;
    address public immutable DELEGATION_MANAGER;
    address public immutable QUORUM_VERIFIER;
    bytes32 public immutable QUORUM_VERIFIER_CODEHASH;

    /// @notice Anti-replay nullifier map keyed by `actionDigest`.
    mapping(bytes32 actionDigest => bool used) public usedDigests;

    event QuorumApprovalConsumed(
        bytes32 indexed actionDigest,
        bytes32 indexed delegationHash,
        address indexed delegator,
        address redeemer,
        bytes32 rosterRoot,
        uint256 policy
    );

    error InvalidDelegationManager();
    error InvalidQuorumVerifier();
    error DelegatedCallNotAllowed();
    error UnauthorizedCaller();
    error UnsupportedExecutionMode();
    error InvalidExecutionCalldata();
    error InvalidTerms();
    error VerifierCodehashMismatch();
    error QuorumProofAlreadyUsed(bytes32 actionDigest);
    error InvalidQuorumProof();

    constructor(address delegationManager_, address quorumVerifier_) {
        if (delegationManager_ == address(0)) revert InvalidDelegationManager();
        if (quorumVerifier_ == address(0) || quorumVerifier_.code.length == 0) revert InvalidQuorumVerifier();

        // Reject EIP-7702 delegation designators (0xef01 prefix).
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(quorumVerifier_, 0, 0, 2)
            prefix := shr(240, mload(0))
        }
        if (prefix == 0xef01) revert InvalidQuorumVerifier();

        // Confirm ERC-8569 IQuorumVerifier support via ERC-165 (`0xcf61b5e4`).
        bytes memory probe = abi.encodeCall(IERC165.supportsInterface, (VERIFY_QUORUM_SELECTOR));
        bool supported;
        assembly ("memory-safe") {
            let ok := staticcall(gas(), quorumVerifier_, add(probe, 32), mload(probe), 0, 32)
            supported := and(and(ok, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
        if (!supported) revert InvalidQuorumVerifier();

        SELF = address(this);
        DELEGATION_MANAGER = delegationManager_;
        QUORUM_VERIFIER = quorumVerifier_;
        QUORUM_VERIFIER_CODEHASH = quorumVerifier_.codehash;
    }

    /// @notice Computes the domain-separated execution hash bound into the quorum approval.
    function computeActionHash(bytes32 delegationHash, address target, uint256 value, bytes calldata callData)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), delegationHash, target, value, callData));
    }

    /// @notice Computes the ERC-8569 `actionDigest` signed by the post-quantum quorum.
    function computeActionDigest(
        bytes32 rosterRoot,
        uint256 policy,
        bytes32 delegationHash,
        address target,
        uint256 value,
        bytes calldata callData
    ) public view returns (bytes32) {
        bytes32 actionHash = computeActionHash(delegationHash, target, value, callData);
        return keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash));
    }

    /// @inheritdoc ICaveatEnforcer
    function beforeAllHook(bytes calldata, bytes calldata, ModeCode, bytes calldata, bytes32, address, address)
        external
        override
    {}

    /// @inheritdoc ICaveatEnforcer
    /// @dev `_terms` encodes `abi.encode(bytes32 rosterRoot, uint256 policy)` (64 bytes).
    ///      `_args` carries the raw ERC-8569 quorum proof bytes forwarded to `IQuorumVerifier.verifyQuorum`.
    function beforeHook(
        bytes calldata _terms,
        bytes calldata _args,
        ModeCode _mode,
        bytes calldata _executionCalldata,
        bytes32 _delegationHash,
        address _delegator,
        address _redeemer
    ) external override {
        if (address(this) != SELF) revert DelegatedCallNotAllowed();
        if (msg.sender != DELEGATION_MANAGER) revert UnauthorizedCaller();
        if (ModeCode.unwrap(_mode) != MODE_SINGLE_DEFAULT) revert UnsupportedExecutionMode();
        if (_executionCalldata.length < 52) revert InvalidExecutionCalldata();
        if (_terms.length != 64) revert InvalidTerms();

        bytes32 rosterRoot = bytes32(_terms[:32]);
        uint256 policy = uint256(bytes32(_terms[32:64]));
        if (rosterRoot == bytes32(0) || policy == 0) revert InvalidTerms();

        bytes32 actionDigest = _digestForExecution(rosterRoot, policy, _delegationHash, _executionCalldata);
        if (usedDigests[actionDigest]) revert QuorumProofAlreadyUsed(actionDigest);
        _verifyQuorum(rosterRoot, actionDigest, policy, _args);

        usedDigests[actionDigest] = true;
        emit QuorumApprovalConsumed(actionDigest, _delegationHash, _delegator, _redeemer, rosterRoot, policy);
    }

    function _digestForExecution(
        bytes32 rosterRoot,
        uint256 policy,
        bytes32 delegationHash,
        bytes calldata executionCalldata
    ) private view returns (bytes32) {
        address target = address(bytes20(executionCalldata[:20]));
        uint256 value = uint256(bytes32(executionCalldata[20:52]));
        bytes32 actionHash =
            keccak256(abi.encode(block.chainid, address(this), delegationHash, target, value, executionCalldata[52:]));
        return keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash));
    }

    function _verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        private
        view
    {
        address verifier = QUORUM_VERIFIER;
        if (verifier.codehash != QUORUM_VERIFIER_CODEHASH) revert VerifierCodehashMismatch();

        bytes memory input = abi.encodeWithSelector(VERIFY_QUORUM_SELECTOR, rosterRoot, actionDigest, policy, proof);
        bool valid;
        assembly ("memory-safe") {
            let ok := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)
            valid := and(and(ok, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
        if (!valid) revert InvalidQuorumProof();
    }

    /// @inheritdoc ICaveatEnforcer
    function afterHook(bytes calldata, bytes calldata, ModeCode, bytes calldata, bytes32, address, address)
        external
        override
    {}

    /// @inheritdoc ICaveatEnforcer
    function afterAllHook(bytes calldata, bytes calldata, ModeCode, bytes calldata, bytes32, address, address)
        external
        override
    {}
}
