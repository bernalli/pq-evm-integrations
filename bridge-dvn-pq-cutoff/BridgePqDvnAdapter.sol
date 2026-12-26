// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @title Minimal ERC-165 interface (0x01ffc9a7)
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title ERC-8569 Post-Quantum Quorum Verifier interface (selector and ERC-165 ID `0xcf61b5e4`)
interface IQuorumVerifier is IERC165 {
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        returns (bool);
}

/// @title Conservation of Authority Rotation Gate interface (ERC-165 ID `0x124b7e98`)
interface ICoaRotationGate {
    error AuthorityConcentrationDetected(uint8 reasonCode, uint16 witnessMask);
    error IncumbentMismatch();
    error Unauthorized();
    error Expired();
    error InvalidEncoding();

    event Migrated(
        uint64 indexed epoch,
        bytes32 indexed oldPolicyHash,
        bytes32 indexed newPolicyHash,
        bytes32 controlDomainsRoot,
        bytes32 executionConfigRoot
    );

    function verifier() external view returns (address);
    function account() external view returns (address);
    function activePolicyHash() external view returns (bytes32);
    function controlDomainsRoot() external view returns (bytes32);
    function domainUniverseRoot() external view returns (bytes32);
    function domainCount() external view returns (uint8);
    function minBlocking() external view returns (uint8);
    function epoch() external view returns (uint64);
    function conservationMode() external view returns (uint8);

    function migrationDigest(bytes32 proposedHash, uint64 validUntil) external view returns (bytes32);
    function migrate(bytes calldata oldPolicy, bytes calldata newPolicy, bytes calldata authWitness) external;
}

/// @title Optional Classical Bridge/DVN Attestation Verifier plugin
interface IClassicalAttestationVerifier {
    function verifyClassicalAttestation(uint64 srcChainId, uint64 srcBlock, bytes32 messageHash, bytes calldata proof)
        external
        view
        returns (bool);
}

/// @title BridgePqDvnAdapter external interface
interface IBridgePqDvnAdapter {
    function verifyLayerZeroDvnAttestation(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 payloadHash,
        bytes32 rosterRoot,
        uint256 policy,
        bytes calldata pqProof
    ) external view returns (bool);

    function verifyHyperlaneIsmMetadata(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 checkpointRoot,
        bytes calldata pqProof
    ) external view returns (bool);

    function verifyMessageAttestation(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 messageHash,
        bool isClassical,
        bytes calldata proof
    ) external view returns (bool);

    function anchorDvnCutoffAndRevokeClassical(
        uint64 srcChainId,
        uint64 cutoffBlock,
        bool revokeClassical,
        uint64 nonce,
        uint64 deadline,
        bytes calldata pqQuorumProof
    ) external;

    function rotateCommitteeRoster(
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 newEpoch,
        uint64 nonce,
        uint64 deadline,
        bytes calldata pqQuorumProof,
        bytes calldata coaGateData
    ) external;
}

/// @title BridgePqDvnAdapter
/// @notice Zero-admin, PQ-quorum-governed bridge/DVN verification and per-source-chain cutoff adapter.
/// @dev Unaudited offline prototype for evaluation and testnets only; do not use with real funds.
///      Key security invariants:
///      1. Delegates PQ quorum verification to a codehash-pinned `IQuorumVerifier` (ERC-8569 `0xcf61b5e4`) via
///         returnbomb-safe bounded `STATICCALL` requiring exact 32-byte `uint256(1)` return decoding, rejecting
///         empty code and ANY `0xef...` prefix (EIP-3541 / EIP-7702 `0xef0100`).
///      2. Enforces per-source-chain monotonic `dvnAnchoredRegistryCutoffBlock` (tightening only once anchored)
///         and irreversible `classicalRevokedByPq` (`revoked_by_pq`) one-way latch. Once `classicalRevokedByPq`
///         is latched, legacy classical attestations are unconditionally rejected; before revocation, cutoff
///         enforcement rejects `srcBlock > cutoff` and relies on `classicalVerifier` to authenticate `srcBlock`
///         independently of any Shor-compromised classical key.
///         Note: `dvnAnchoredRegistryCutoffBlock` is an informational per-chain anchor, not an L1 finality proof.
///      3. Binds every ERC-8569 `actionDigest` to a 5-tuple `(chainId, address(this), quorumVerifierCodehash,
///         purposeTag, nonceOrEpoch)` plus exact action payload fields, preventing cross-chain, cross-adapter,
///         cross-purpose, and nonce replays.
///      4. Supports optional `ICoaRotationGate` (`0x124b7e98`) organizational-independence verification during
///         committee/guardian-set rotations via one-shot post-deploy `activateCoaGate` (avoiding circular deploy
///         deadlocks with spec-conformant gates requiring `account.code.length > 0`), failing closed across all
///         `verify*` and state-changing entrypoints until activated, pinning both `coaRotationGate` and
///         `coaRotationGate.verifier()` by codehash while rejecting any `0xef...` prefix, binding
///         `gate.account() == address(this)`, authenticating `migrate(...)` via transient ERC-1271
///         `isValidSignature` (`0x1626ba7e`) scoped strictly to `_reentrancyLock == 2` and
///         `msg.sender == coaRotationGate`, and binding CoA policy payloads to `(rosterRoot, policy)` where
///         CoA mode requires the verifier to interpret `policy == ((uint256(threshold) << 16) | uint256(seatCount))`.
///      5. Enforces `SELF` `address(this)` isolation across all entrypoints (no `DELEGATECALL` hijack).
contract BridgePqDvnAdapter is IERC165, IBridgePqDvnAdapter {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------

    /// @notice ERC-8569 `IQuorumVerifier` interface ID and `verifyQuorum` selector (`0xcf61b5e4`).
    bytes4 public constant ERC8569_INTERFACE_ID = 0xcf61b5e4;

    /// @notice `ICoaRotationGate` ERC-165 interface ID (`0x124b7e98`).
    bytes4 public constant COA_ROTATION_GATE_INTERFACE_ID = 0x124b7e98;

    /// @notice Gas ceiling for ERC-165 discovery checks per ERC-165 specification.
    uint256 private constant ERC165_GAS_LIMIT = 30_000;

    /// @notice ERC-1271 magic return value (`bytes4(keccak256("isValidSignature(bytes32,bytes)"))`).
    bytes4 private constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    /// @notice Minimum and maximum byte length of a canonical `ICoaRotationGate` encoded policy
    ///         (97 B header + >= 1 seat byte + >= 2 program bytes = 100 B minimum; 449 B maximum).
    uint256 private constant COA_POLICY_MIN_BYTES = 100;
    uint256 private constant COA_POLICY_MAX_BYTES = 449;

    /// @notice Domain purpose tag for LayerZero v2 custom DVN attestations.
    bytes32 public constant PURPOSE_LAYERZERO_DVN = keccak256("GLAUX_BRIDGE_DVN_LZ_V1");

    /// @notice Domain purpose tag for Hyperlane custom/Aggregation ISM metadata attestations.
    bytes32 public constant PURPOSE_HYPERLANE_ISM = keccak256("GLAUX_BRIDGE_DVN_HL_ISM_V1");

    /// @notice Domain purpose tag for generic cross-chain PQ message attestations.
    bytes32 public constant PURPOSE_MESSAGE_ATTESTATION = keccak256("GLAUX_BRIDGE_DVN_MSG_V1");

    /// @notice Domain purpose tag for per-source-chain cutoff anchoring and irreversible classical revocation.
    bytes32 public constant PURPOSE_ANCHOR_CUTOFF = keccak256("GLAUX_BRIDGE_DVN_ANCHOR_CUTOFF_V1");

    /// @notice Domain purpose tag for PQ-quorum-governed committee/guardian-set rotation.
    bytes32 public constant PURPOSE_ROTATE_COMMITTEE = keccak256("GLAUX_BRIDGE_DVN_ROTATE_COMMITTEE_V1");

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error DelegatedCallForbidden();
    error ReentrancyForbidden();
    error InvalidQuorumVerifier();
    error InvalidCoaRotationGate();
    error InvalidClassicalVerifier();
    error Banned0xefTarget(address target);
    error InvalidGasCap();
    error InvalidRosterRoot();
    error InvalidPolicy();
    error InvalidSourceChain();
    error InvalidCutoffBlock();
    error CutoffLooseningForbidden(uint64 srcChainId, uint64 existingCutoff, uint64 proposedCutoff);
    error NoCutoffStateChange();
    error InvalidEpoch(uint64 expectedEpoch, uint64 providedEpoch);
    error NonceAlreadyUsed(uint64 nonce);
    error ProofExpired(uint64 deadline, uint256 currentTimestamp);
    error InvalidQuorumProof();
    error UnexpectedCoaGateData();
    error MissingCoaGateData();
    error CoaGateNotActivated();
    error CoaGateAlreadyActivated();
    error CoaGateCodehashMismatch();
    error CoaPolicyInvalidLength();
    error CoaPolicyRosterMismatch();
    error CoaPolicyConfigMismatch();
    error CoaGateMigrationCheckFailed();

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event CoaGateActivated(
        address indexed coaRotationGate,
        bytes32 indexed coaRotationGateCodehash,
        bytes32 indexed initialPolicyHash,
        bytes32 controlDomainsRoot
    );

    event DvnCutoffAnchored(
        uint64 indexed srcChainId,
        uint64 previousCutoffBlock,
        uint64 newCutoffBlock,
        bool classicalRevoked,
        uint64 nonce
    );

    event ClassicalPermanentlyRevoked(uint64 indexed srcChainId, uint64 anchoredCutoffBlock);

    event CommitteeRosterRotated(
        uint64 indexed newEpoch,
        bytes32 indexed previousRosterRoot,
        bytes32 indexed newRosterRoot,
        uint256 previousPolicy,
        uint256 newPolicy,
        bool coaGateEnforced,
        uint64 nonce
    );

    // -------------------------------------------------------------------------
    // Immutables
    // -------------------------------------------------------------------------

    address private immutable SELF;

    /// @notice Pinned ERC-8569 `IQuorumVerifier` contract address.
    address public immutable quorumVerifier;

    /// @notice Pinned runtime codehash of `quorumVerifier` captured at deployment.
    bytes32 public immutable quorumVerifierCodehash;

    /// @notice Bounded gas ceiling forwarded to `quorumVerifier` and `classicalVerifier` `STATICCALL`s.
    uint256 public immutable verifierGasCap;

    /// @notice Optional pinned `ICoaRotationGate` contract (`address(0)` if disabled).
    address public immutable coaRotationGate;

    /// @notice Bounded gas ceiling forwarded to `coaRotationGate` calls (`0` if gate disabled).
    uint256 public immutable coaGateGasCap;

    /// @notice Optional pinned legacy classical attestation verifier (`address(0)` = classical fail-closed).
    address public immutable classicalVerifier;

    /// @notice Pinned runtime codehash of `classicalVerifier` (`bytes32(0)` if disabled).
    bytes32 public immutable classicalVerifierCodehash;

    // -------------------------------------------------------------------------
    // Storage (Zero Admin Keys — Strictly PQ-Quorum-Governed)
    // -------------------------------------------------------------------------

    /// @notice Pinned runtime codehash of `coaRotationGate` (set once by `activateCoaGate`; `bytes32(0)` if disabled).
    bytes32 public coaRotationGateCodehash;

    /// @notice Whether `coaRotationGate` has completed one-shot post-deploy activation (true immediately when disabled).
    bool public coaGateActivated;

    /// @notice Pinned `ICoaRotationGate.verifier()` address captured at `activateCoaGate` (`address(0)` if disabled).
    address public coaPolicyVerifier;

    /// @notice Pinned runtime codehash of `coaPolicyVerifier` (`bytes32(0)` if disabled).
    bytes32 public coaPolicyVerifierCodehash;

    /// @notice Transient ERC-1271 migration digest active only during an in-flight `ICoaRotationGate.migrate` call.
    bytes32 private _transientCoaDigest;

    /// @notice Active post-quantum committee/guardian roster root.
    bytes32 public activeRosterRoot;

    /// @notice Active ERC-8569 quorum policy bitmask/threshold encoding.
    uint256 public activePolicy;

    /// @notice Strictly monotonic committee epoch counter.
    uint64 public committeeEpoch;

    /// @notice Reentrancy lock (`1` = unlocked, `2` = locked).
    uint256 private _reentrancyLock;

    /// @notice Per-source-chain anchored native cutoff block height (monotonic tightening only once non-zero).
    mapping(uint64 => uint64) public dvnAnchoredRegistryCutoffBlock;

    /// @notice Per-source-chain irreversible PQ revocation latch (`revoked_by_pq`); once true, never resets.
    mapping(uint64 => bool) public classicalRevokedByPq;

    /// @notice Single-use anti-replay nonces for PQ-quorum state transitions.
    mapping(uint64 => bool) public usedNonces;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier noDelegateCall() {
        if (address(this) != SELF) revert DelegatedCallForbidden();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyForbidden();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /// @param _quorumVerifier Deployed ERC-8569 `IQuorumVerifier` contract (non-empty, non-`0xef`).
    /// @param _verifierGasCap Non-zero gas bound for verifier `STATICCALL`s (set high enough for the pinned verifier,
    ///        e.g., `>= 16_500_000` for `Fp4Compact128V2` or `>= 9_000_000` for `v0.9.0` STARK profiles).
    /// @param _coaRotationGate Predicted CREATE/CREATE2 address of `ICoaRotationGate` (`0x124b7e98`), or `address(0)`.
    ///        When non-zero, deploy the gate pointing to `address(this)` and call `activateCoaGate(initialCoaPolicy)`.
    /// @param _coaGateGasCap Gas bound for `ICoaRotationGate` calls (must be non-zero when gate is set, `0` otherwise).
    /// @param _classicalVerifier Optional classical verifier plugin or `address(0)` (classical fail-closed).
    /// @param _initialRosterRoot Non-zero initial PQ committee/guardian roster root.
    /// @param _initialPolicy Non-zero initial ERC-8569 quorum policy. When CoA mode is enabled, the verifier MUST use
    ///        the packed `(uint256(threshold) << 16) | uint256(seatCount)` layout matching `initialCoaPolicy`.
    constructor(
        address _quorumVerifier,
        uint256 _verifierGasCap,
        address _coaRotationGate,
        uint256 _coaGateGasCap,
        address _classicalVerifier,
        bytes32 _initialRosterRoot,
        uint256 _initialPolicy
    ) {
        if (_quorumVerifier == address(0) || _quorumVerifier.code.length == 0) {
            revert InvalidQuorumVerifier();
        }
        if (_hasBanned0xefPrefix(_quorumVerifier)) revert Banned0xefTarget(_quorumVerifier);
        if (_verifierGasCap == 0) revert InvalidGasCap();
        if (!_supportsErc165Interface(_quorumVerifier, ERC8569_INTERFACE_ID)) {
            revert InvalidQuorumVerifier();
        }

        if (_initialRosterRoot == bytes32(0)) revert InvalidRosterRoot();
        if (_initialPolicy == 0) revert InvalidPolicy();

        if (_coaRotationGate != address(0)) {
            if (_coaRotationGate == address(this)) revert InvalidCoaRotationGate();
            if (_coaGateGasCap == 0) revert InvalidGasCap();
        } else {
            if (_coaGateGasCap != 0) revert InvalidGasCap();
        }

        bytes32 classicalHash = bytes32(0);
        if (_classicalVerifier != address(0)) {
            if (_classicalVerifier.code.length == 0) revert InvalidClassicalVerifier();
            if (_hasBanned0xefPrefix(_classicalVerifier)) {
                revert Banned0xefTarget(_classicalVerifier);
            }
            classicalHash = _classicalVerifier.codehash;
        }

        SELF = address(this);
        quorumVerifier = _quorumVerifier;
        quorumVerifierCodehash = _quorumVerifier.codehash;
        verifierGasCap = _verifierGasCap;
        coaRotationGate = _coaRotationGate;
        coaGateGasCap = _coaGateGasCap;
        classicalVerifier = _classicalVerifier;
        classicalVerifierCodehash = classicalHash;

        coaGateActivated = (_coaRotationGate == address(0));
        activeRosterRoot = _initialRosterRoot;
        activePolicy = _initialPolicy;
        committeeEpoch = 0;
        _reentrancyLock = 1;
    }

    // -------------------------------------------------------------------------
    // One-Shot Post-Deploy CoA Gate Activation & Transient ERC-1271 Hook
    // -------------------------------------------------------------------------

    /// @notice Permissionless one-shot binding of the deployed `coaRotationGate` after deployment.
    /// @dev Resolves the circular deploy dependency with spec-conformant `ICoaRotationGate` contracts whose
    ///      constructors require `account.code.length > 0`. Verifies non-empty non-`0xef` code on both `gate` and
    ///      `gate.verifier()`, full ERC-165 compliance (`0x01ffc9a7`, `0x124b7e98`, `!0xffffffff`),
    ///      `gate.account() == address(this)`, `epoch() == 0`, policy binding to `(activeRosterRoot, activePolicy)`,
    ///      `activePolicyHash() == keccak256(initialCoaPolicy)`, and `controlDomainsRoot()`, then permanently pins
    ///      `coaRotationGateCodehash`, `coaPolicyVerifier`, `coaPolicyVerifierCodehash`, and `coaGateActivated = true`.
    function activateCoaGate(bytes calldata initialCoaPolicy) external noDelegateCall nonReentrant {
        address gate = coaRotationGate;
        if (gate == address(0)) revert InvalidCoaRotationGate();
        if (coaGateActivated) revert CoaGateAlreadyActivated();
        if (gate.code.length == 0) revert InvalidCoaRotationGate();
        if (_hasBanned0xefPrefix(gate)) revert Banned0xefTarget(gate);
        if (!_supportsErc165Interface(gate, COA_ROTATION_GATE_INTERFACE_ID)) {
            revert InvalidCoaRotationGate();
        }

        bytes32 expectedInitCtrl = _validateCoaPolicyBinding(initialCoaPolicy, activeRosterRoot, activePolicy);
        bytes32 expectedInitHash = keccak256(initialCoaPolicy);

        address gateVerifier;
        {
            (bool okAccount, address gateAccount) =
                _staticCallAddress(gate, ERC165_GAS_LIMIT, abi.encodeCall(ICoaRotationGate.account, ()));
            (bool okVer, address verAddr) =
                _staticCallAddress(gate, ERC165_GAS_LIMIT, abi.encodeCall(ICoaRotationGate.verifier, ()));
            (bool okEpoch, uint64 initGateEpoch) =
                _staticCallUint64(gate, ERC165_GAS_LIMIT, abi.encodeCall(ICoaRotationGate.epoch, ()));
            if (
                !okAccount || gateAccount != address(this) || !okVer || verAddr == address(0)
                    || verAddr.code.length == 0 || !okEpoch || initGateEpoch != 0
            ) {
                revert InvalidCoaRotationGate();
            }
            if (_hasBanned0xefPrefix(verAddr)) revert Banned0xefTarget(verAddr);
            gateVerifier = verAddr;
        }
        {
            (bool okHash, bytes32 initPolicyHash) =
                _staticCallBytes32(gate, ERC165_GAS_LIMIT, abi.encodeCall(ICoaRotationGate.activePolicyHash, ()));
            (bool okCtrl, bytes32 initControlRoot) =
                _staticCallBytes32(gate, ERC165_GAS_LIMIT, abi.encodeCall(ICoaRotationGate.controlDomainsRoot, ()));
            if (!okHash || initPolicyHash != expectedInitHash || !okCtrl || initControlRoot != expectedInitCtrl) {
                revert InvalidCoaRotationGate();
            }
        }

        bytes32 gateCodehash = gate.codehash;
        coaRotationGateCodehash = gateCodehash;
        coaPolicyVerifier = gateVerifier;
        coaPolicyVerifierCodehash = gateVerifier.codehash;
        coaGateActivated = true;
        emit CoaGateActivated(gate, gateCodehash, expectedInitHash, expectedInitCtrl);
    }

    /// @notice Spec-conformant transient ERC-1271 hook for `ICoaRotationGate.migrate(...)`.
    /// @dev Returns `0x1626ba7e` ONLY while `rotateCommitteeRoster` is actively calling `coaRotationGate.migrate`
    ///      (`address(this) == SELF`, `_reentrancyLock == 2`, `coaGateActivated`, `msg.sender == coaRotationGate`,
    ///      and exact `_transientCoaDigest` match). Always returns `0xffffffff` outside that narrow execution window.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        if (
            address(this) == SELF && _reentrancyLock == 2 && coaGateActivated && msg.sender == coaRotationGate
                && _transientCoaDigest != bytes32(0) && hash == _transientCoaDigest
        ) {
            return ERC1271_MAGIC_VALUE;
        }
        return 0xffffffff;
    }

    // -------------------------------------------------------------------------
    // Dual Protocol Entrypoints (LayerZero v2 DVN, Hyperlane ISM, Generic)
    // -------------------------------------------------------------------------

    /// @inheritdoc IBridgePqDvnAdapter
    /// @dev Compatible with custom `ILayerZeroDVN` verifier plugins (zero `EndpointV2` / `ULN302` fork).
    ///      Enforces exact match against `activeRosterRoot` and `activePolicy` so callers cannot substitute
    ///      weaker rosters or stale epochs. Fails closed on `DELEGATECALL`, unactivated CoA gate, invalid inputs,
    ///      or verifier errors.
    function verifyLayerZeroDvnAttestation(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 payloadHash,
        bytes32 rosterRoot,
        uint256 policy,
        bytes calldata pqProof
    ) external view override returns (bool) {
        if (address(this) != SELF || _reentrancyLock != 1 || !coaGateActivated) return false;
        if (srcChainId == 0 || srcBlock == 0 || payloadHash == bytes32(0) || pqProof.length == 0) {
            return false;
        }
        if (rosterRoot == bytes32(0) || rosterRoot != activeRosterRoot || policy != activePolicy) {
            return false;
        }

        bytes32 actionDigest =
            _computeLayerZeroActionDigest(srcChainId, srcBlock, payloadHash, rosterRoot, policy, committeeEpoch);
        return _verifyQuorumProof(rosterRoot, actionDigest, policy, pqProof);
    }

    /// @inheritdoc IBridgePqDvnAdapter
    /// @dev Compatible with Hyperlane custom ISMs and Aggregation ISMs alongside legacy MultisigISMs.
    ///      Verifies the PQ quorum attestation over `checkpointRoot`; verifying that a specific Hyperlane
    ///      message is included in `checkpointRoot` remains the responsibility of the calling ISM/Mailbox.
    function verifyHyperlaneIsmMetadata(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 checkpointRoot,
        bytes calldata pqProof
    ) external view override returns (bool) {
        if (address(this) != SELF || _reentrancyLock != 1 || !coaGateActivated) return false;
        if (srcChainId == 0 || srcBlock == 0 || checkpointRoot == bytes32(0) || pqProof.length == 0) {
            return false;
        }

        bytes32 roster = activeRosterRoot;
        uint256 policy = activePolicy;
        bytes32 actionDigest =
            _computeHyperlaneActionDigest(srcChainId, srcBlock, checkpointRoot, roster, policy, committeeEpoch);
        return _verifyQuorumProof(roster, actionDigest, policy, pqProof);
    }

    /// @inheritdoc IBridgePqDvnAdapter
    /// @dev Classical messages (`isClassical == true`) fail closed if `!coaGateActivated`, if
    ///      `classicalRevokedByPq[srcChainId]` is set, if `dvnAnchoredRegistryCutoffBlock[srcChainId] == 0`, if
    ///      `srcBlock > cutoff`, or if `classicalVerifier` is unset/mismatched/rejects. PQ messages verify a 5-tuple
    ///      domain-separated ERC-8569 quorum proof.
    function verifyMessageAttestation(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 messageHash,
        bool isClassical,
        bytes calldata proof
    ) external view override returns (bool) {
        if (address(this) != SELF || _reentrancyLock != 1 || !coaGateActivated) return false;
        if (srcChainId == 0 || srcBlock == 0 || messageHash == bytes32(0) || proof.length == 0) {
            return false;
        }

        if (isClassical) {
            if (classicalRevokedByPq[srcChainId]) return false;
            uint64 cutoff = dvnAnchoredRegistryCutoffBlock[srcChainId];
            if (cutoff == 0 || srcBlock > cutoff) return false;
            return _verifyClassicalProof(srcChainId, srcBlock, messageHash, proof);
        }

        bytes32 roster = activeRosterRoot;
        uint256 policy = activePolicy;
        bytes32 actionDigest =
            _computeMessageActionDigest(srcChainId, srcBlock, messageHash, roster, policy, committeeEpoch);
        return _verifyQuorumProof(roster, actionDigest, policy, proof);
    }

    // -------------------------------------------------------------------------
    // Per-Source-Chain Monotonic Cutoff & Irreversible PQ Revocation
    // -------------------------------------------------------------------------

    /// @inheritdoc IBridgePqDvnAdapter
    /// @dev Strictly PQ-quorum authenticated with single-use `nonce`, `deadline`, and 5-tuple binding
    ///      `(chainId, address(this), quorumVerifierCodehash, PURPOSE_ANCHOR_CUTOFF, nonce)`.
    ///      Once `dvnAnchoredRegistryCutoffBlock[srcChainId]` is set, subsequent anchors may ONLY tighten
    ///      (lower) the cutoff or latch `classicalRevokedByPq[srcChainId] = true`. Once `classicalRevokedByPq`
    ///      is latched true, `revokeClassical = false` never resurrects legacy classical verification.
    function anchorDvnCutoffAndRevokeClassical(
        uint64 srcChainId,
        uint64 cutoffBlock,
        bool revokeClassical,
        uint64 nonce,
        uint64 deadline,
        bytes calldata pqQuorumProof
    ) external override noDelegateCall nonReentrant {
        if (!coaGateActivated) revert CoaGateNotActivated();
        if (srcChainId == 0) revert InvalidSourceChain();
        if (cutoffBlock == 0) revert InvalidCutoffBlock();
        if (block.timestamp > deadline) revert ProofExpired(deadline, block.timestamp);
        if (usedNonces[nonce]) revert NonceAlreadyUsed(nonce);
        if (pqQuorumProof.length == 0) revert InvalidQuorumProof();

        uint64 existingCutoff = dvnAnchoredRegistryCutoffBlock[srcChainId];
        bool alreadyRevoked = classicalRevokedByPq[srcChainId];

        if (existingCutoff != 0) {
            if (cutoffBlock > existingCutoff) {
                revert CutoffLooseningForbidden(srcChainId, existingCutoff, cutoffBlock);
            }
            if (cutoffBlock == existingCutoff && (!revokeClassical || alreadyRevoked)) {
                revert NoCutoffStateChange();
            }
        }

        bytes32 roster = activeRosterRoot;
        uint256 policy = activePolicy;
        bytes32 actionDigest = _computeAnchorCutoffDigest(srcChainId, cutoffBlock, revokeClassical, nonce, deadline);
        if (!_verifyQuorumProof(roster, actionDigest, policy, pqQuorumProof)) {
            revert InvalidQuorumProof();
        }

        usedNonces[nonce] = true;
        if (existingCutoff == 0 || cutoffBlock < existingCutoff) {
            dvnAnchoredRegistryCutoffBlock[srcChainId] = cutoffBlock;
        }
        bool nowRevoked = alreadyRevoked;
        if (revokeClassical && !alreadyRevoked) {
            classicalRevokedByPq[srcChainId] = true;
            nowRevoked = true;
            emit ClassicalPermanentlyRevoked(srcChainId, cutoffBlock);
        }

        emit DvnCutoffAnchored(srcChainId, existingCutoff, cutoffBlock, nowRevoked, nonce);
    }

    // -------------------------------------------------------------------------
    // PQ-Quorum-Governed Committee Rotation (+ Optional ICoaRotationGate)
    // -------------------------------------------------------------------------

    /// @inheritdoc IBridgePqDvnAdapter
    /// @dev Rotates `activeRosterRoot`, `activePolicy`, and `committeeEpoch` strictly via the incumbent
    ///      PQ quorum. When `coaRotationGate` is configured, requires prior one-shot `activateCoaGate` binding,
    ///      verifies pinned codehash + `!0xef`, enforces full `_validateCoaPolicyBinding` binding of `oldPolicy` to
    ///      `(activeRosterRoot, activePolicy)` and `newPolicyBytes` to `(newRosterRoot, newPolicy)` (including
    ///      `executionConfigRoot`, `controlDomainsRoot`, and packed `((threshold << 16) | seatCount)`), scopes
    ///      transient ERC-1271 `isValidSignature` to the gate's `migrationDigest(...)` while executing the
    ///      codehash-pinned bounded-gas `CALL` to `ICoaRotationGate.migrate(...)` before exposing the new roster in
    ///      storage (with `_reentrancyLock == 2` blocking reentrant and read-only `verify*` calls), immediately clears
    ///      `_transientCoaDigest`, and post-verifies via bounded `STATICCALL`s that the gate advanced `epoch()` from
    ///      `committeeEpoch` to `newEpoch` and installed both `keccak256(newPolicyBytes)` and `newPolicyControlRoot`.
    function rotateCommitteeRoster(
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 newEpoch,
        uint64 nonce,
        uint64 deadline,
        bytes calldata pqQuorumProof,
        bytes calldata coaGateData
    ) external override noDelegateCall nonReentrant {
        if (!coaGateActivated) revert CoaGateNotActivated();
        if (newRosterRoot == bytes32(0)) revert InvalidRosterRoot();
        if (newPolicy == 0) revert InvalidPolicy();
        uint64 previousEpoch = committeeEpoch;
        {
            uint64 expectedEpoch = previousEpoch + 1;
            if (newEpoch != expectedEpoch) revert InvalidEpoch(expectedEpoch, newEpoch);
        }
        if (block.timestamp > deadline) revert ProofExpired(deadline, block.timestamp);
        if (usedNonces[nonce]) revert NonceAlreadyUsed(nonce);
        if (pqQuorumProof.length == 0) revert InvalidQuorumProof();

        _checkCoaGatePreconditions(coaGateData);

        {
            bytes32 actionDigest = _computeRotateCommitteeDigest(
                newEpoch, newRosterRoot, newPolicy, nonce, deadline, keccak256(coaGateData)
            );
            if (!_verifyQuorumProof(activeRosterRoot, actionDigest, activePolicy, pqQuorumProof)) {
                revert InvalidQuorumProof();
            }
        }

        bytes32 previousRosterRoot = activeRosterRoot;
        uint256 previousPolicy = activePolicy;

        // Burn nonce immediately; keep incumbent roster/policy active until CoA gate approves.
        usedNonces[nonce] = true;

        if (coaRotationGate != address(0)) {
            _enforceCoaRotationGate(newPolicy, newRosterRoot, coaGateData);
        }

        activeRosterRoot = newRosterRoot;
        activePolicy = newPolicy;
        committeeEpoch = newEpoch;

        emit CommitteeRosterRotated(
            newEpoch, previousRosterRoot, newRosterRoot, previousPolicy, newPolicy, coaRotationGate != address(0), nonce
        );
    }

    function _checkCoaGatePreconditions(bytes calldata coaGateData) private view {
        address gate = coaRotationGate;
        if (gate == address(0)) {
            if (coaGateData.length != 0) revert UnexpectedCoaGateData();
        } else {
            if (!coaGateActivated) revert CoaGateNotActivated();
            if (coaGateData.length == 0) revert MissingCoaGateData();
            address policyVerifier = coaPolicyVerifier;
            if (
                gate.code.length == 0 || _hasBanned0xefPrefix(gate) || gate.codehash != coaRotationGateCodehash
                    || policyVerifier.code.length == 0 || _hasBanned0xefPrefix(policyVerifier)
                    || policyVerifier.codehash != coaPolicyVerifierCodehash
            ) {
                revert CoaGateCodehashMismatch();
            }
        }
    }

    // -------------------------------------------------------------------------
    // ERC-165 & Digest View Helpers
    // -------------------------------------------------------------------------

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IBridgePqDvnAdapter).interfaceId;
    }

    /// @notice Returns the canonical 5-tuple domain prefix hash binding chain, adapter, pinned verifier,
    ///         purpose tag, and nonce or epoch.
    function computeDomainTupleHash(bytes32 purposeTag, uint64 nonceOrEpoch)
        external
        view
        noDelegateCall
        returns (bytes32)
    {
        return _computeDomainTupleHash(purposeTag, nonceOrEpoch);
    }

    /// @notice Computes the ERC-8569 `actionDigest` for `verifyLayerZeroDvnAttestation`.
    function computeLayerZeroActionDigest(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 payloadHash,
        bytes32 rosterRoot,
        uint256 policy,
        uint64 epoch
    ) external view noDelegateCall returns (bytes32) {
        return _computeLayerZeroActionDigest(srcChainId, srcBlock, payloadHash, rosterRoot, policy, epoch);
    }

    /// @notice Computes the ERC-8569 `actionDigest` for `verifyHyperlaneIsmMetadata`.
    function computeHyperlaneActionDigest(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 checkpointRoot,
        bytes32 rosterRoot,
        uint256 policy,
        uint64 epoch
    ) external view noDelegateCall returns (bytes32) {
        return _computeHyperlaneActionDigest(srcChainId, srcBlock, checkpointRoot, rosterRoot, policy, epoch);
    }

    /// @notice Computes the ERC-8569 `actionDigest` for PQ `verifyMessageAttestation`.
    function computeMessageActionDigest(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 messageHash,
        bytes32 rosterRoot,
        uint256 policy,
        uint64 epoch
    ) external view noDelegateCall returns (bytes32) {
        return _computeMessageActionDigest(srcChainId, srcBlock, messageHash, rosterRoot, policy, epoch);
    }

    /// @notice Computes the ERC-8569 `actionDigest` for `anchorDvnCutoffAndRevokeClassical`.
    function computeAnchorCutoffDigest(
        uint64 srcChainId,
        uint64 cutoffBlock,
        bool revokeClassical,
        uint64 nonce,
        uint64 deadline
    ) external view noDelegateCall returns (bytes32) {
        return _computeAnchorCutoffDigest(srcChainId, cutoffBlock, revokeClassical, nonce, deadline);
    }

    /// @notice Computes the ERC-8569 `actionDigest` for `rotateCommitteeRoster`.
    function computeRotateCommitteeDigest(
        uint64 newEpoch,
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 nonce,
        uint64 deadline,
        bytes32 coaGateDataHash
    ) external view noDelegateCall returns (bytes32) {
        return _computeRotateCommitteeDigest(newEpoch, newRosterRoot, newPolicy, nonce, deadline, coaGateDataHash);
    }

    // -------------------------------------------------------------------------
    // Internal Digest, Verifier, CoA Gate & Bytecode-Guard Primitives
    // -------------------------------------------------------------------------

    function _computeDomainTupleHash(bytes32 purposeTag, uint64 nonceOrEpoch) private view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), quorumVerifierCodehash, purposeTag, nonceOrEpoch));
    }

    function _computeLayerZeroActionDigest(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 payloadHash,
        bytes32 rosterRoot,
        uint256 policy,
        uint64 epoch
    ) private view returns (bytes32) {
        bytes32 domainTuple = _computeDomainTupleHash(PURPOSE_LAYERZERO_DVN, epoch);
        return keccak256(abi.encode(domainTuple, srcChainId, srcBlock, payloadHash, rosterRoot, policy));
    }

    function _computeHyperlaneActionDigest(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 checkpointRoot,
        bytes32 rosterRoot,
        uint256 policy,
        uint64 epoch
    ) private view returns (bytes32) {
        bytes32 domainTuple = _computeDomainTupleHash(PURPOSE_HYPERLANE_ISM, epoch);
        return keccak256(abi.encode(domainTuple, srcChainId, srcBlock, checkpointRoot, rosterRoot, policy));
    }

    function _computeMessageActionDigest(
        uint64 srcChainId,
        uint64 srcBlock,
        bytes32 messageHash,
        bytes32 rosterRoot,
        uint256 policy,
        uint64 epoch
    ) private view returns (bytes32) {
        bytes32 domainTuple = _computeDomainTupleHash(PURPOSE_MESSAGE_ATTESTATION, epoch);
        return keccak256(abi.encode(domainTuple, srcChainId, srcBlock, messageHash, rosterRoot, policy));
    }

    function _computeAnchorCutoffDigest(
        uint64 srcChainId,
        uint64 cutoffBlock,
        bool revokeClassical,
        uint64 nonce,
        uint64 deadline
    ) private view returns (bytes32) {
        bytes32 domainTuple = _computeDomainTupleHash(PURPOSE_ANCHOR_CUTOFF, nonce);
        bytes32 committeeHash = keccak256(abi.encode(committeeEpoch, activeRosterRoot, activePolicy));
        return keccak256(abi.encode(domainTuple, srcChainId, cutoffBlock, revokeClassical, deadline, committeeHash));
    }

    function _computeRotateCommitteeDigest(
        uint64 newEpoch,
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 nonce,
        uint64 deadline,
        bytes32 coaGateDataHash
    ) private view returns (bytes32) {
        bytes32 domainTuple = _computeDomainTupleHash(PURPOSE_ROTATE_COMMITTEE, nonce);
        bytes32 transitionHash =
            keccak256(abi.encode(committeeEpoch, newEpoch, activeRosterRoot, activePolicy, newRosterRoot, newPolicy));
        return keccak256(abi.encode(domainTuple, transitionHash, deadline, coaGateDataHash));
    }

    function _verifyQuorumProof(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata pqProof)
        private
        view
        returns (bool)
    {
        address verifier = quorumVerifier;
        if (verifier.code.length == 0) return false;
        if (_hasBanned0xefPrefix(verifier)) return false;
        if (verifier.codehash != quorumVerifierCodehash) return false;

        bytes memory callData =
            abi.encodeCall(IQuorumVerifier.verifyQuorum, (rosterRoot, actionDigest, policy, pqProof));
        return _staticCallBool32(verifier, verifierGasCap, callData);
    }

    function _verifyClassicalProof(uint64 srcChainId, uint64 srcBlock, bytes32 messageHash, bytes calldata proof)
        private
        view
        returns (bool)
    {
        address verifier = classicalVerifier;
        if (verifier == address(0) || verifier.code.length == 0) return false;
        if (_hasBanned0xefPrefix(verifier)) return false;
        if (verifier.codehash != classicalVerifierCodehash) return false;

        bytes memory callData = abi.encodeCall(
            IClassicalAttestationVerifier.verifyClassicalAttestation, (srcChainId, srcBlock, messageHash, proof)
        );
        return _staticCallBool32(verifier, verifierGasCap, callData);
    }

    function _validateCoaPolicyBinding(bytes memory pol, bytes32 expectedRosterRoot, uint256 expectedPolicy)
        private
        pure
        returns (bytes32 controlDomainsRoot)
    {
        uint256 len = pol.length;
        if (len < COA_POLICY_MIN_BYTES || len > COA_POLICY_MAX_BYTES) {
            revert CoaPolicyInvalidLength();
        }

        uint8 seatCount = uint8(pol[96]);
        uint256 progOffset = 97 + uint256(seatCount);
        if (seatCount == 0 || len != progOffset + 4) revert CoaPolicyInvalidLength();

        uint8 op0 = uint8(pol[progOffset]);
        uint8 op1 = uint8(pol[progOffset + 1]);
        uint8 threshold = uint8(pol[progOffset + 2]);
        uint8 progSeats = uint8(pol[progOffset + 3]);
        if (op0 != 1 || op1 != 3 || threshold == 0 || threshold > seatCount || progSeats != seatCount) {
            revert CoaPolicyConfigMismatch();
        }
        if (expectedPolicy != ((uint256(threshold) << 16) | uint256(seatCount))) {
            revert CoaPolicyConfigMismatch();
        }

        bytes32 execConfigRoot;
        bytes32 policyRosterRoot;
        assembly ("memory-safe") {
            execConfigRoot := mload(add(pol, 0x20))
            controlDomainsRoot := mload(add(pol, 0x40))
            policyRosterRoot := mload(add(pol, 0x60))
        }
        if (policyRosterRoot != expectedRosterRoot) revert CoaPolicyRosterMismatch();

        bytes memory domains = new bytes(seatCount);
        for (uint256 i = 0; i < seatCount; ++i) {
            domains[i] = pol[97 + i];
        }
        bytes memory program = new bytes(4);
        program[0] = bytes1(op0);
        program[1] = bytes1(op1);
        program[2] = bytes1(threshold);
        program[3] = bytes1(progSeats);

        if (controlDomainsRoot != keccak256(abi.encode(domains))) {
            revert CoaPolicyConfigMismatch();
        }
        if (execConfigRoot != keccak256(abi.encode(expectedRosterRoot, uint256(seatCount), domains, program))) {
            revert CoaPolicyConfigMismatch();
        }
    }

    function _enforceCoaRotationGate(
        uint256 expectedNewPolicy,
        bytes32 expectedNewRosterRoot,
        bytes calldata coaGateData
    ) private {
        (bytes memory oldPolicy, bytes memory newPolicyBytes, bytes memory authWitness) =
            abi.decode(coaGateData, (bytes, bytes, bytes));

        _validateCoaPolicyBinding(oldPolicy, activeRosterRoot, activePolicy);
        bytes32 newPolicyControlRoot =
            _validateCoaPolicyBinding(newPolicyBytes, expectedNewRosterRoot, expectedNewPolicy);

        if (authWitness.length < 8) revert CoaGateMigrationCheckFailed();
        uint64 validUntil;
        assembly ("memory-safe") {
            validUntil := shr(192, mload(add(authWitness, 0x20)))
        }

        address gate = coaRotationGate;
        uint64 expectedOldEpoch = committeeEpoch;
        bytes32 expectedHash = keccak256(newPolicyBytes);
        bytes32 migDigest;
        {
            (bool okBefore, uint64 gateEpochBefore) =
                _staticCallUint64(gate, coaGateGasCap, abi.encodeCall(ICoaRotationGate.epoch, ()));
            (bool okMig, bytes32 digest) = _staticCallBytes32(
                gate, coaGateGasCap, abi.encodeCall(ICoaRotationGate.migrationDigest, (expectedHash, validUntil))
            );
            if (!okBefore || gateEpochBefore != expectedOldEpoch || !okMig || digest == bytes32(0)) {
                revert CoaGateMigrationCheckFailed();
            }
            migDigest = digest;
        }

        _transientCoaDigest = migDigest;
        ICoaRotationGate(gate).migrate{gas: coaGateGasCap}(oldPolicy, newPolicyBytes, authWitness);
        _transientCoaDigest = bytes32(0);

        address policyVerifier = coaPolicyVerifier;
        if (
            gate.code.length == 0 || _hasBanned0xefPrefix(gate) || gate.codehash != coaRotationGateCodehash
                || policyVerifier.code.length == 0 || _hasBanned0xefPrefix(policyVerifier)
                || policyVerifier.codehash != coaPolicyVerifierCodehash
        ) {
            revert CoaGateCodehashMismatch();
        }
        {
            (bool okVerAfter, address gateVerAfter) =
                _staticCallAddress(gate, coaGateGasCap, abi.encodeCall(ICoaRotationGate.verifier, ()));
            (bool okAfter, uint64 gateEpochAfter) =
                _staticCallUint64(gate, coaGateGasCap, abi.encodeCall(ICoaRotationGate.epoch, ()));
            (bool okHash, bytes32 installedHash) =
                _staticCallBytes32(gate, coaGateGasCap, abi.encodeCall(ICoaRotationGate.activePolicyHash, ()));
            (bool okCtrl, bytes32 installedControlRoot) =
                _staticCallBytes32(gate, coaGateGasCap, abi.encodeCall(ICoaRotationGate.controlDomainsRoot, ()));
            if (
                !okVerAfter || gateVerAfter != policyVerifier || !okAfter || !okHash || !okCtrl
                    || gateEpochAfter != expectedOldEpoch + 1 || installedHash != expectedHash
                    || installedControlRoot != newPolicyControlRoot
            ) {
                revert CoaGateMigrationCheckFailed();
            }
        }
    }

    function _supportsErc165Interface(address target, bytes4 interfaceId) private view returns (bool) {
        if (!_staticCallBool32(
                target, ERC165_GAS_LIMIT, abi.encodeCall(IERC165.supportsInterface, (type(IERC165).interfaceId))
            )) {
            return false;
        }
        if (!_staticCallFalse32(
                target, ERC165_GAS_LIMIT, abi.encodeCall(IERC165.supportsInterface, (bytes4(0xffffffff)))
            )) {
            return false;
        }
        return _staticCallBool32(target, ERC165_GAS_LIMIT, abi.encodeCall(IERC165.supportsInterface, (interfaceId)));
    }

    /// @dev Returnbomb-proof `STATICCALL`: caps copied output at 32 bytes, requires exact `returndatasize() == 32`,
    ///      and accepts ONLY canonical `uint256(1)`. Any revert, empty return, oversized return, or dirty word fails closed.
    function _staticCallBool32(address target, uint256 gasLimit, bytes memory callData)
        private
        view
        returns (bool valid)
    {
        assembly ("memory-safe") {
            mstore(0x00, 0)
            let ok := staticcall(gasLimit, target, add(callData, 0x20), mload(callData), 0x00, 0x20)
            let word := mload(0x00)
            valid := and(and(ok, eq(returndatasize(), 0x20)), eq(word, 1))
        }
    }

    /// @dev Returnbomb-proof `STATICCALL` requiring exact 32-byte canonical `uint256(0)` (`false`).
    function _staticCallFalse32(address target, uint256 gasLimit, bytes memory callData)
        private
        view
        returns (bool isFalse)
    {
        assembly ("memory-safe") {
            mstore(0x00, 1)
            let ok := staticcall(gasLimit, target, add(callData, 0x20), mload(callData), 0x00, 0x20)
            let word := mload(0x00)
            isFalse := and(and(ok, eq(returndatasize(), 0x20)), iszero(word))
        }
    }

    /// @dev Returnbomb-proof `STATICCALL` decoding a canonical 32-byte `address` (zero dirty high bits).
    function _staticCallAddress(address target, uint256 gasLimit, bytes memory callData)
        private
        view
        returns (bool answered, address value)
    {
        assembly ("memory-safe") {
            mstore(0x00, 0)
            let ok := staticcall(gasLimit, target, add(callData, 0x20), mload(callData), 0x00, 0x20)
            let word := mload(0x00)
            answered := and(and(ok, eq(returndatasize(), 0x20)), iszero(shr(160, word)))
            if answered { value := word }
        }
    }

    /// @dev Returnbomb-proof `STATICCALL` decoding a canonical 32-byte `uint64` (zero dirty high bits).
    function _staticCallUint64(address target, uint256 gasLimit, bytes memory callData)
        private
        view
        returns (bool answered, uint64 value)
    {
        assembly ("memory-safe") {
            mstore(0x00, 0)
            let ok := staticcall(gasLimit, target, add(callData, 0x20), mload(callData), 0x00, 0x20)
            let word := mload(0x00)
            answered := and(and(ok, eq(returndatasize(), 0x20)), lt(word, shl(64, 1)))
            if answered { value := word }
        }
    }

    /// @dev Returnbomb-proof `STATICCALL` decoding an exact 32-byte `bytes32`.
    function _staticCallBytes32(address target, uint256 gasLimit, bytes memory callData)
        private
        view
        returns (bool answered, bytes32 value)
    {
        assembly ("memory-safe") {
            mstore(0x00, 0)
            let ok := staticcall(gasLimit, target, add(callData, 0x20), mload(callData), 0x00, 0x20)
            answered := and(ok, eq(returndatasize(), 0x20))
            if answered { value := mload(0x00) }
        }
    }

    /// @dev Returns true when `target` has non-empty code beginning with `0xef` (EIP-3541 / EIP-7702 `0xef0100`).
    function _hasBanned0xefPrefix(address target) private view returns (bool banned) {
        assembly ("memory-safe") {
            let size := extcodesize(target)
            if gt(size, 0) {
                mstore(0x00, 0)
                extcodecopy(target, 0x00, 0, 1)
                banned := eq(byte(0, mload(0x00)), 0xef)
            }
        }
    }
}
