// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @title Minimal ERC-165 interface (`0x01ffc9a7`)
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title ERC-8569 Post-Quantum Quorum Verifier base interface (selector and ERC-165 ID `0xcf61b5e4`)
interface IQuorumVerifier is IERC165 {
    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        returns (bool);
}

/// @title ERC-8569 Bound Post-Quantum Quorum Verifier extension (selector and ERC-165 ID `0x3228f624`)
interface IQuorumVerifierBound is IQuorumVerifier {
    function verifyQuorumBound(
        bytes32 rosterRoot,
        bytes32 actionDigest,
        uint256 policy,
        bytes32 signerBinding,
        bytes calldata proof
    ) external view returns (bool);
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

/// @title Safe Transaction Guard interface (Safe v1.3.0 / v1.4.1 `Guard` and Safe v1.5.0 `ITransactionGuard`)
/// @dev Exact ERC-165 XOR ID verified via `solc 0.8.28 --hashes`:
///      `0x75f0bb52` (`checkTransaction`) ^ `0x93271368` (`checkAfterExecution`) = `0xe6d7a83a`.
interface ISafeTransactionGuard {
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 hash, bool success) external;
}

/// @title Safe v1.5.0 Module Guard interface (`IModuleGuard`)
/// @dev Exact ERC-165 XOR ID verified via `solc 0.8.28 --hashes`:
///      `0x728c2972` (`checkModuleTransaction`) ^ `0x2acc37aa` (`checkAfterModuleExecution`) = `0x58401ed8`.
interface ISafeModuleGuard {
    function checkModuleTransaction(address to, uint256 value, bytes memory data, uint8 operation, address module)
        external
        returns (bytes32 moduleTxHash);

    function checkAfterModuleExecution(bytes32 txHash, bool success) external;
}

/// @title Minimal read surface exposed by Safe v1.4.1 / v1.5.0 (`Safe` + `StorageAccessible`)
interface ISafeMinimal {
    function nonce() external view returns (uint256);
    function getThreshold() external view returns (uint256);
    function getOwners() external view returns (address[] memory);
    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);
}

/// @title SafeErc8569CoaGuard external control-plane interface
interface ISafeErc8569CoaGuard {
    struct OwnerMutationRequest {
        bytes32 safeTxHash;
        bytes32 callParamsHash;
        uint64 safeNonce;
        bytes32 newRosterRoot;
        uint256 newPolicy;
        uint64 newEpoch;
        uint64 deadline;
        bytes32 signerBinding;
    }

    function authorizeSafeTxWithPqQuorum(
        bytes32 safeTxHash,
        bytes32 callParamsHash,
        uint64 safeNonce,
        bytes32 purposeTag,
        uint64 deadline,
        bytes32 signerBinding,
        bytes calldata pqQuorumProof
    ) external;

    function authorizeModuleTxWithPqQuorum(
        bytes32 moduleTxHash,
        bytes32 callParamsHash,
        uint64 moduleNonce,
        bytes32 purposeTag,
        uint64 deadline,
        bytes32 signerBinding,
        bytes calldata pqQuorumProof
    ) external;

    function authorizeOwnerMutationWithCoa(
        OwnerMutationRequest calldata req,
        bytes calldata pqQuorumProof,
        bytes calldata coaGateData
    ) external;

    function rotatePqCouncilPolicy(
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 newEpoch,
        uint64 nonce,
        uint64 deadline,
        bytes32 signerBinding,
        bytes calldata pqQuorumProof,
        bytes calldata coaGateData
    ) external;

    function enablePqRequiredMode(uint64 nonce, uint64 deadline, bytes32 signerBinding, bytes calldata pqQuorumProof)
        external;

    function isSafeTxAuthorized(bytes32 safeTxHash) external view returns (bool);

    function classifySafeOperation(address to, bytes calldata data, uint8 operation) external view returns (uint8);
}

/// @title SafeErc8569CoaGuard
/// @notice Zero-admin drop-in Safe v1.4.1 / v1.5.0 Transaction & Module Guard enforcing ERC-8569 bound
///         post-quantum quorum co-authorization (`0x3228f624`), Conservation-of-Authority (`0x124b7e98`)
///         owner/roster rotations, guard-detachment protection, and an irreversible PQ-only Q-Day latch.
/// @dev Unaudited offline prototype for evaluation and testnets only; do not use with real funds.
///      Key security invariants:
///      1. Immutable binding to a single `SAFE`, `SELF = address(this)` (no `DELEGATECALL` hijack),
///         codehash-pinned `quorumVerifier` (`IQuorumVerifier 0xcf61b5e4` + `IQuorumVerifierBound 0x3228f624`),
///         and optional codehash-pinned `coaRotationGate` (`ICoaRotationGate 0x124b7e98`), rejecting empty code
///         and ANY `0xef...` prefix (EIP-3541 / EIP-7702 `0xef0100`).
///      2. All governance / self-targeting Safe calls (`setGuard`, `setModuleGuard`, `addOwnerWithThreshold`,
///         `removeOwner`, `swapOwner`, `changeThreshold`, `enableModule`, `disableModule`, `setFallbackHandler`,
///         and any non-empty self-call), all `DELEGATECALL` (`operation == 1`) calls, and ALL transactions once
///         `pqRequiredMode` is latched require a single-use, unexpired, current-epoch PQ Quorum Ticket.
///      3. `setGuard` / `setModuleGuard` and any storage write altering `GUARD_STORAGE_SLOT` (or an active
///         `MODULE_GUARD_STORAGE_SLOT` on Safe v1.5.0) require `PURPOSE_GUARD_MIGRATION`; `checkAfterExecution`
///         and `checkAfterModuleExecution` verify slot integrity fail-closed via `SAFE.getStorageAt`.
///      4. Owner/threshold mutations enforce `ICoaRotationGate.migrate(...)` whenever `coaRotationGate` is set,
///         binding `oldPolicy[64:96] == activeRosterRoot`, `newPolicy[64:96] == newRosterRoot`, pre/post `epoch()`,
///         `activePolicyHash()`, `controlDomainsRoot()`, `!0xef`, and pinned codehash.
///      5. Active execution lock (`_inExecution`) blocks nested reentrancy, callback state mutations, and
///         read-only reentrancy (`isSafeTxAuthorized` returns `false` while locked).
contract SafeErc8569CoaGuard is IERC165, ISafeTransactionGuard, ISafeModuleGuard, ISafeErc8569CoaGuard {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------

    /// @notice ERC-8569 base `IQuorumVerifier` interface ID (`0xcf61b5e4`).
    bytes4 public constant ERC8569_INTERFACE_ID = 0xcf61b5e4;

    /// @notice ERC-8569 bound `IQuorumVerifierBound` interface ID (`0x3228f624`).
    bytes4 public constant ERC8569_BOUND_INTERFACE_ID = 0x3228f624;

    /// @notice `ICoaRotationGate` ERC-165 interface ID (`0x124b7e98`).
    bytes4 public constant COA_ROTATION_GATE_INTERFACE_ID = 0x124b7e98;

    /// @notice Safe v1.4.1 `Guard` and Safe v1.5.0 `ITransactionGuard` interface ID (`0xe6d7a83a`).
    bytes4 public constant SAFE_TRANSACTION_GUARD_INTERFACE_ID = 0xe6d7a83a;

    /// @notice Safe v1.5.0 `IModuleGuard` interface ID (`0x58401ed8`).
    bytes4 public constant SAFE_MODULE_GUARD_INTERFACE_ID = 0x58401ed8;

    /// @notice Safe `GuardManager` storage slot: `keccak256("guard_manager.guard.address")`.
    bytes32 public constant SAFE_GUARD_STORAGE_SLOT =
        0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;

    /// @notice Safe v1.5.0 `ModuleManager` guard slot: `keccak256("module_manager.module_guard.address")`.
    bytes32 public constant SAFE_MODULE_GUARD_STORAGE_SLOT =
        0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947;

    /// @notice Safe governance function selectors (verified via `solc 0.8.28 --hashes`).
    uint32 internal constant SEL_ADD_OWNER_WITH_THRESHOLD = 0x0d582f13;
    uint32 internal constant SEL_REMOVE_OWNER = 0xf8dc5dd9;
    uint32 internal constant SEL_SWAP_OWNER = 0xe318b52b;
    uint32 internal constant SEL_CHANGE_THRESHOLD = 0x694e80c3;
    uint32 internal constant SEL_ENABLE_MODULE = 0x610b5925;
    uint32 internal constant SEL_DISABLE_MODULE = 0xe009cfde;
    uint32 internal constant SEL_SET_GUARD = 0xe19a9dd9;
    uint32 internal constant SEL_SET_MODULE_GUARD = 0xe068df37;
    uint32 internal constant SEL_SET_FALLBACK_HANDLER = 0xf08a0323;

    /// @notice ERC-1271 return constants for transient `ICoaRotationGate` authorization.
    bytes4 private constant ERC1271_MAGIC_VALUE = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID_VALUE = 0xffffffff;

    /// @notice Maximum Safe owner count accepted by bounded returnbomb-safe `getOwners()` read.
    uint256 private constant MAX_SAFE_OWNERS = 256;

    /// @notice Operation classification codes returned by `classifySafeOperation`.
    uint8 public constant OP_STANDARD = 0;
    uint8 public constant OP_PQ_REQUIRED_ALL = 1;
    uint8 public constant OP_HIGH_IMPACT = 2;
    uint8 public constant OP_OWNER_MUTATION = 3;
    uint8 public constant OP_GUARD_MIGRATION = 4;

    /// @notice Domain separation purpose tags.
    bytes32 public constant PURPOSE_SAFE_EXEC = keccak256("GLAUX_SAFE_ERC8569_EXEC_V1");
    bytes32 public constant PURPOSE_GUARD_MIGRATION = keccak256("GLAUX_SAFE_ERC8569_GUARD_MIGRATION_V1");
    bytes32 public constant PURPOSE_OWNER_ROTATION = keccak256("GLAUX_SAFE_ERC8569_OWNER_ROTATION_V1");
    bytes32 public constant PURPOSE_ROTATE_COUNCIL = keccak256("GLAUX_SAFE_ERC8569_ROTATE_COUNCIL_V1");
    bytes32 public constant PURPOSE_ENABLE_PQ_ONLY = keccak256("GLAUX_SAFE_ERC8569_ENABLE_PQ_ONLY_V1");
    bytes32 public constant PURPOSE_MODULE_EXEC = keccak256("GLAUX_SAFE_ERC8569_MODULE_EXEC_V1");

    /// @notice Gas limits for ERC-165 and bounded `SAFE` view reads.
    uint256 private constant ERC165_GAS_LIMIT = 30_000;
    uint256 private constant SAFE_READ_GAS_LIMIT = 100_000;
    uint256 private constant SAFE_HASH_GAS_LIMIT = 500_000;
    /// @dev Must cover a fully cold `getOwners()` read at `MAX_SAFE_OWNERS` (256 * 2,100 = 537,600 gas of `SLOAD`s
    ///      alone); otherwise a large Safe passes the warm post-check and then fails every later cold pre-check.
    uint256 private constant SAFE_OWNERS_GAS_LIMIT = 1_000_000;

    /// @notice Canonical `ICoaRotationGate` encoded policy length bounds (100..449 bytes).
    uint256 private constant COA_POLICY_MIN_BYTES = 100;
    uint256 private constant COA_POLICY_MAX_BYTES = 449;

    // -------------------------------------------------------------------------
    // Structs
    // -------------------------------------------------------------------------

    struct PqExecTicket {
        bool exists;
        bool isModuleTx;
        bool coaVerified;
        uint64 safeNonce;
        uint64 deadline;
        uint64 authorizedEpoch;
        bytes32 purposeTag;
        bytes32 callParamsHash;
        bytes32 signerBinding;
    }

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error DelegatedCallForbidden();
    error ReentrancyForbidden();
    error OnlySafe();
    error InvalidSafe();
    error InvalidQuorumVerifier();
    error InvalidCoaRotationGate();
    error Banned0xefTarget(address target);
    error InvalidGasCap();
    error InvalidRosterRoot();
    error InvalidPolicy();
    error InvalidOperation(uint8 operation);
    error InvalidPurposeTag(bytes32 purposeTag);
    error InvalidSignerBinding();
    error InvalidSafeTxHash();
    error InvalidCallParamsHash();
    error InvalidSafeNonce();
    error StaleSafeNonce(uint64 expectedMin, uint64 provided);
    error ProofExpired(uint64 deadline, uint256 currentTimestamp);
    error NonceAlreadyUsed(uint64 nonce);
    error ActionDigestAlreadyUsed(bytes32 actionDigest);
    error TxHashAlreadyConsumed(bytes32 txHash);
    error TicketAlreadyActive(bytes32 txHash);
    error InvalidQuorumProof();
    error PqAuthorizationRequired(uint8 opClass, bytes32 txHash);
    error PqTicketPurposeMismatch(bytes32 expectedPurpose, bytes32 actualPurpose);
    error PqTicketEpochMismatch(uint64 currentEpoch, uint64 ticketEpoch);
    error PqTicketNonceMismatch(uint64 expectedNonce, uint64 ticketNonce);
    error PqTicketParamsMismatch();
    error PqTicketExpired(uint64 deadline, uint256 currentTimestamp);
    error CoaGateRequiredForOwnerMutation();
    error CoaGateNotConfigured();
    error CoaGateNotActivated();
    error CoaGateAlreadyActivated();
    error UnexpectedCoaGateData();
    error MissingCoaGateData();
    error CoaGateCodehashMismatch();
    error CoaPolicyInvalidLength();
    error CoaPolicyRosterMismatch();
    error CoaPolicyConfigMismatch();
    error CoaPolicyInvalidRoots();
    error CoaGateMigrationCheckFailed();
    error InvalidEpoch(uint64 expectedEpoch, uint64 providedEpoch);
    error PqRequiredModeAlreadyEnabled();
    error NoActiveExecution();
    error ExecutionTxHashMismatch(bytes32 expectedTxHash, bytes32 actualTxHash);
    error SafeStateReadFailed();
    error GuardTamperingDetected(address expectedGuard, address observedGuard);
    error InvalidMigrationTarget(address target);
    error PqRequiredModeDowngradeForbidden(address target);
    error UnauthorizedOwnerOrThresholdMutation(bytes32 expectedOwnersHash, bytes32 observedOwnersHash);

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event SafeTxPqAuthorized(
        bytes32 indexed safeTxHash,
        bytes32 indexed purposeTag,
        uint64 safeNonce,
        uint64 deadline,
        uint64 councilEpoch,
        bytes32 signerBinding,
        bool isModuleTx,
        bool coaVerified
    );

    event SafeTxChecked(
        bytes32 indexed safeTxHash, uint8 opClass, bool pqTicketConsumed, bool isModuleTx, uint64 nonceUsed
    );

    event SafeTxAfterExecutionVerified(
        bytes32 indexed txHash, bool success, bool isModuleTx, bool guardMigrationAllowed
    );

    event PqCouncilPolicyRotated(
        uint64 indexed newEpoch,
        bytes32 indexed previousRosterRoot,
        bytes32 indexed newRosterRoot,
        uint256 previousPolicy,
        uint256 newPolicy,
        bool coaGateEnforced,
        bytes32 signerBinding,
        uint64 nonceOrSafeNonce
    );

    event PqRequiredModeEnabled(uint64 indexed nonce, uint64 councilEpoch, bytes32 signerBinding);

    event CoaGateActivated(
        address indexed coaRotationGate,
        address indexed coaPolicyVerifier,
        bytes32 indexed initialPolicyHash,
        bytes32 controlDomainsRoot
    );

    // -------------------------------------------------------------------------
    // Immutables
    // -------------------------------------------------------------------------

    address private immutable SELF;

    /// @notice Pinned Safe v1.4.1 / v1.5.0 smart account guarded by this contract.
    address public immutable SAFE;

    /// @notice Pinned ERC-8569 `IQuorumVerifier` + `IQuorumVerifierBound` verifier contract.
    address public immutable quorumVerifier;

    /// @notice Pinned runtime codehash of `quorumVerifier` captured at deployment.
    bytes32 public immutable quorumVerifierCodehash;

    /// @notice Bounded gas ceiling forwarded to `quorumVerifier` `STATICCALL`s.
    uint256 public immutable verifierGasCap;

    /// @notice Optional pinned `ICoaRotationGate` (`0x124b7e98`) contract (`address(0)` if disabled).
    address public immutable coaRotationGate;

    /// @notice Bounded gas ceiling forwarded to `coaRotationGate` calls (`0` if disabled).
    uint256 public immutable coaGateGasCap;

    // -------------------------------------------------------------------------
    // Storage (Zero Admin Keys — Strictly PQ-Quorum-Governed)
    // -------------------------------------------------------------------------

    /// @notice Active post-quantum Security Council / multisig roster root.
    bytes32 public activeRosterRoot;

    /// @notice Active ERC-8569 quorum policy encoding (`(threshold << 16) | seatCount`).
    uint256 public activePolicy;

    /// @notice Pinned runtime codehash of `coaRotationGate` (pinned once by `activateCoaGate`; zero if disabled).
    bytes32 public coaRotationGateCodehash;

    /// @notice Pinned runtime codehash of `_coaPolicyVerifier` (pinned once by `activateCoaGate`; zero if disabled).
    bytes32 private _coaPolicyVerifierCodehash;

    /// @notice Pinned `ICoaRotationGate.verifier()` address (pinned once by `activateCoaGate`; zero if disabled).
    address private _coaPolicyVerifier;

    /// @notice Strictly monotonic PQ council policy epoch counter.
    uint64 public councilEpoch;

    /// @notice Irreversible one-way latch: once true, ALL Safe txs require PQ quorum pre-authorization.
    bool public pqRequiredMode;

    /// @notice Whether `coaRotationGate` has completed one-shot post-deploy activation (`true` if disabled).
    bool public coaGateActivated;

    /// @notice Strictly monotonic Safe v1.5.0 module-transaction guard nonce.
    uint64 public moduleTxNonce;

    /// @notice Execution & reentrancy lock (`1` = idle, `2` = locked inside Safe execution or control call).
    uint256 private _inExecution;

    /// @notice Active in-flight transaction hash bound between `check*Transaction` and `checkAfter*Execution`.
    bytes32 private _activeTxHash;

    /// @notice Whether the active in-flight execution holds `PURPOSE_GUARD_MIGRATION`.
    bool private _activeGuardMigrationAllowed;

    /// @notice Whether the active in-flight execution holds `PURPOSE_OWNER_ROTATION` (+ `coaVerified`).
    bool private _activeOwnerMutationAllowed;

    /// @notice Whether the active in-flight execution is a Safe v1.5.0 module transaction.
    bool private _activeIsModule;

    /// @notice `SAFE_MODULE_GUARD_STORAGE_SLOT` address observed before the active execution.
    address private _activeModuleGuardBefore;

    /// @notice `SAFE` proxy `slot 0` (`singleton` mastercopy) observed before the active execution.
    address private _activeSingletonBefore;

    /// @notice Hash of `(SAFE.getThreshold(), SAFE.getOwners())` observed before the active execution.
    bytes32 private _activeOwnersHashBefore;

    /// @notice Last synchronized `ICoaRotationGate.activePolicyHash()` commitment.
    bytes32 private _syncedCoaPolicyHash;

    /// @notice Single-call transient `ICoaRotationGate.migrationDigest` authorized during `gate.migrate`.
    bytes32 private _transientCoaDigest;

    /// @notice Active pre-authorized single-use PQ execution tickets keyed by `safeTxHash` / `moduleTxHash`.
    mapping(bytes32 => PqExecTicket) private _pqExecTickets;

    /// @notice Consumed `safeTxHash` / `moduleTxHash` values (blocks re-authorization or replay).
    mapping(bytes32 => bool) public consumedTxHashes;

    /// @notice Consumed ERC-8569 `actionDigest` values (blocks expired proof replay).
    mapping(bytes32 => bool) public usedActionDigests;

    /// @notice Single-use nonces for `rotatePqCouncilPolicy` and `enablePqRequiredMode`.
    mapping(uint64 => bool) public usedControlNonces;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    // -------------------------------------------------------------------------
    // Internal Guard Entry Checks
    // -------------------------------------------------------------------------

    function _checkNoDelegateCall() private view {
        if (address(this) != SELF) _revert(DelegatedCallForbidden.selector);
    }

    function _checkSafeCaller() private view {
        _checkNoDelegateCall();
        if (msg.sender != SAFE) _revert(OnlySafe.selector);
    }

    function _enterLock() private {
        _checkNoDelegateCall();
        if (_inExecution != 1) _revert(ReentrancyForbidden.selector);
        _inExecution = 2;
    }

    function _exitLock() private {
        _inExecution = 1;
    }

    function _revert(bytes4 sel) private pure {
        assembly ("memory-safe") {
            mstore(0x00, sel)
            revert(0x00, 0x04)
        }
    }

    function _enterSafeCheck(uint8 operation) private view {
        _checkSafeCaller();
        if (_inExecution != 1) _revert(ReentrancyForbidden.selector);
        if (operation > 1) revert InvalidOperation(operation);
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /// @param _safe Deployed Safe v1.4.1 / v1.5.0 smart account address (non-empty, non-`0xef`).
    /// @param _quorumVerifier Deployed ERC-8569 + `IQuorumVerifierBound` contract (non-empty, non-`0xef`).
    /// @param _verifierGasCap Non-zero gas bound for verifier `STATICCALL`s.
    /// @param _coaRotationGate Predicted `ICoaRotationGate` (`0x124b7e98`) address (activated post-deploy) or `address(0)`.
    /// @param _coaGateGasCap Gas bound for `ICoaRotationGate` calls (non-zero iff `_coaRotationGate != address(0)`).
    /// @param _initialRosterRoot Non-zero initial PQ council roster root.
    /// @param _initialPolicy Non-zero canonical initial ERC-8569 quorum policy (`(threshold << 16) | seatCount`).
    constructor(
        address _safe,
        address _quorumVerifier,
        uint256 _verifierGasCap,
        address _coaRotationGate,
        uint256 _coaGateGasCap,
        bytes32 _initialRosterRoot,
        uint256 _initialPolicy
    ) {
        if (_safe == address(0) || _safe.code.length == 0) {
            revert InvalidSafe();
        }
        if (_hasBanned0xefPrefix(_safe)) revert Banned0xefTarget(_safe);

        if (_quorumVerifier == address(0) || _quorumVerifier.code.length == 0) {
            revert InvalidQuorumVerifier();
        }
        if (_hasBanned0xefPrefix(_quorumVerifier)) revert Banned0xefTarget(_quorumVerifier);
        if (_verifierGasCap == 0) revert InvalidGasCap();
        if (
            !_supportsErc165Interface(_quorumVerifier, ERC8569_INTERFACE_ID)
                || !_supportsErc165Interface(_quorumVerifier, ERC8569_BOUND_INTERFACE_ID)
        ) {
            revert InvalidQuorumVerifier();
        }

        if (_initialRosterRoot == bytes32(0)) revert InvalidRosterRoot();
        _validatePolicyWord(_initialPolicy);

        if ((_coaRotationGate == address(0)) != (_coaGateGasCap == 0)) {
            revert InvalidGasCap();
        }

        SELF = address(this);
        SAFE = _safe;
        quorumVerifier = _quorumVerifier;
        quorumVerifierCodehash = _quorumVerifier.codehash;
        verifierGasCap = _verifierGasCap;
        coaRotationGate = _coaRotationGate;
        coaGateGasCap = _coaGateGasCap;

        activeRosterRoot = _initialRosterRoot;
        activePolicy = _initialPolicy;
        coaGateActivated = (_coaRotationGate == address(0));
        _inExecution = 1;
    }

    /// @notice Permissionless one-shot post-deploy activation and codehash pinning of `coaRotationGate`.
    /// @dev Resolves the spec-conformant `ICoaRotationGate` circular deployment dependency: deploy this guard first
    ///      with the predicted gate address, deploy `ICoaRotationGate` bound to `account() == address(this)` (passing
    ///      `account_.code.length > 0`), then invoke `activateCoaGate(initialCoaPolicy)` once.
    function activateCoaGate(bytes calldata initialCoaPolicy) external {
        _enterLock();
        address gate = coaRotationGate;
        if (gate == address(0)) _revert(InvalidCoaRotationGate.selector);
        if (coaGateActivated) _revert(CoaGateAlreadyActivated.selector);
        if (initialCoaPolicy.length == 0) _revert(MissingCoaGateData.selector);

        _requireCoaContractClean(gate);
        if (!_supportsErc165Interface(gate, COA_ROTATION_GATE_INTERFACE_ID)) {
            _revert(InvalidCoaRotationGate.selector);
        }

        bytes32 expectedCtrl = _validateCanonicalCoaPolicy(initialCoaPolicy, activeRosterRoot, activePolicy);
        bytes32 expectedHash = keccak256(initialCoaPolicy);

        address coaVer;
        {
            (bool okAcc, address gateAccount) =
                _staticCallSelAddress(gate, ERC165_GAS_LIMIT, ICoaRotationGate.account.selector);
            if (!okAcc || gateAccount != address(this)) _revert(InvalidCoaRotationGate.selector);

            (bool okVer, address gateVerifier) =
                _staticCallSelAddress(gate, ERC165_GAS_LIMIT, ICoaRotationGate.verifier.selector);
            if (!okVer) _revert(InvalidCoaRotationGate.selector);
            _requireCoaContractClean(gateVerifier);
            coaVer = gateVerifier;
        }
        {
            (bool okState, uint64 initEpoch, bytes32 initHash, bytes32 initCtrl) =
                _readCoaGateState(gate, ERC165_GAS_LIMIT);
            (bool okUniv, bytes32 initUniverse) =
                _staticCallSelBytes32(gate, ERC165_GAS_LIMIT, ICoaRotationGate.domainUniverseRoot.selector);
            (bool okMode, uint64 initMode) =
                _staticCallSelUint64(gate, ERC165_GAS_LIMIT, ICoaRotationGate.conservationMode.selector);
            if (
                !okState || initEpoch != 0 || initHash != expectedHash || initCtrl != expectedCtrl || !okUniv
                    || initUniverse == bytes32(0) || !okMode || (initMode != 1 && initMode != 2)
            ) {
                _revert(InvalidCoaRotationGate.selector);
            }
        }

        coaRotationGateCodehash = gate.codehash;
        _coaPolicyVerifier = coaVer;
        _coaPolicyVerifierCodehash = coaVer.codehash;
        _syncedCoaPolicyHash = expectedHash;
        coaGateActivated = true;

        emit CoaGateActivated(gate, coaVer, expectedHash, expectedCtrl);
        _exitLock();
    }

    function _requireCoaContractClean(address target) private view {
        if (target == address(0) || target.code.length == 0) {
            _revert(InvalidCoaRotationGate.selector);
        }
        if (_hasBanned0xefPrefix(target)) revert Banned0xefTarget(target);
    }

    // -------------------------------------------------------------------------
    // Safe Transaction Guard (`ISafeTransactionGuard`: 0xe6d7a83a)
    // -------------------------------------------------------------------------

    /// @inheritdoc ISafeTransactionGuard
    /// @dev Called by `SAFE.execTransaction` right after `SAFE` increments `nonce++` and checks owner signatures.
    ///      Enforces `_inExecution` lock until `checkAfterExecution`, classifies operation risk, requires and
    ///      consumes a single-use PQ Quorum Ticket whenever required, and snapshots Safe proxy `singleton` (`slot 0`),
    ///      `SAFE_MODULE_GUARD_STORAGE_SLOT`, and `(getThreshold(), getOwners())` state.
    function checkTransaction(
        address to,
        uint256,
        bytes calldata data,
        uint8 operation,
        uint256,
        uint256,
        uint256,
        address,
        address payable,
        bytes memory,
        address
    ) external override {
        _enterSafeCheck(operation);

        uint8 opClass = _classifyOperationCalldata(to, data, operation);
        uint64 executedSafeNonce = _readExecutedSafeNonce();
        bytes32 safeTxHash = _querySafeTxHashFromCheckTx(data, executedSafeNonce);
        bytes32 callParamsHash = _hashSafeCallParamsFromCheckTx(keccak256(data));

        (bool consumed, bool allowGuardMigration, bool allowOwnerMutation) =
            _enforceAndConsumeTicket(safeTxHash, callParamsHash, executedSafeNonce, opClass, false);

        _enterActiveExecution(safeTxHash, allowGuardMigration, allowOwnerMutation, false);

        emit SafeTxChecked(safeTxHash, opClass, consumed, false, executedSafeNonce);
    }

    /// @inheritdoc ISafeTransactionGuard
    /// @dev Enforces `msg.sender == SAFE`, verifies exact `_activeTxHash`, releases `_inExecution` lock, and
    ///      verifies post-execution integrity of `SAFE` `singleton` (`slot 0`), `SAFE_GUARD_STORAGE_SLOT`,
    ///      `SAFE_MODULE_GUARD_STORAGE_SLOT`, and `(getThreshold(), getOwners())`.
    function checkAfterExecution(bytes32 hash, bool success) external override {
        _checkAfterExecution(hash, success, false);
    }

    // -------------------------------------------------------------------------
    // Safe v1.5.0 Module Guard (`ISafeModuleGuard`: 0x58401ed8)
    // -------------------------------------------------------------------------

    /// @inheritdoc ISafeModuleGuard
    /// @dev Enforces identical PQ quorum & CoA rules on Safe v1.5.0 module transactions (`execTransactionFromModule`).
    function checkModuleTransaction(address to, uint256 value, bytes calldata data, uint8 operation, address module)
        external
        override
        returns (bytes32 moduleTxHash)
    {
        _enterSafeCheck(operation);

        uint64 currentModNonce = moduleTxNonce;
        bytes32 callParamsHash = _hashModuleCallParams(to, value, keccak256(data), operation, module);
        moduleTxHash = computeModuleTxHash(callParamsHash, module, currentModNonce);

        uint8 opClass = _classifyOperationCalldata(to, data, operation);
        (bool consumed, bool allowGuardMigration, bool allowOwnerMutation) =
            _enforceAndConsumeTicket(moduleTxHash, callParamsHash, currentModNonce, opClass, true);

        moduleTxNonce = currentModNonce + 1;
        _enterActiveExecution(moduleTxHash, allowGuardMigration, allowOwnerMutation, true);

        emit SafeTxChecked(moduleTxHash, opClass, consumed, true, currentModNonce);
    }

    /// @inheritdoc ISafeModuleGuard
    /// @dev Verifies module execution lock consistency and full post-execution Safe governance integrity.
    function checkAfterModuleExecution(bytes32 txHash, bool success) external override {
        _checkAfterExecution(txHash, success, true);
    }

    function _checkAfterExecution(bytes32 txHash, bool success, bool isModule) private {
        _checkSafeCaller();
        if (_inExecution != 2 || _activeIsModule != isModule) _revert(NoActiveExecution.selector);
        if (txHash != _activeTxHash) revert ExecutionTxHashMismatch(_activeTxHash, txHash);

        _fetchAndClearActiveExecution(txHash, success, isModule);
    }

    // -------------------------------------------------------------------------
    // PQ Quorum Pre-Authorization & Zero-Admin Governance Control Plane
    // -------------------------------------------------------------------------

    /// @inheritdoc ISafeErc8569CoaGuard
    /// @dev Pre-authorizes a single-use Safe transaction ticket via `IQuorumVerifierBound` (`0x3228f624`).
    ///      When `coaRotationGate != address(0)`, `PURPOSE_OWNER_ROTATION` MUST go through
    ///      `authorizeOwnerMutationWithCoa` instead so Conservation-of-Authority cannot be bypassed.
    function authorizeSafeTxWithPqQuorum(
        bytes32 safeTxHash,
        bytes32 callParamsHash,
        uint64 safeNonce,
        bytes32 purposeTag,
        uint64 deadline,
        bytes32 signerBinding,
        bytes calldata pqQuorumProof
    ) external override {
        _authorizeTicket(
            safeTxHash, callParamsHash, safeNonce, purposeTag, deadline, signerBinding, pqQuorumProof, false
        );
    }

    /// @inheritdoc ISafeErc8569CoaGuard
    /// @dev Pre-authorizes a single-use Safe v1.5.0 module transaction ticket via `IQuorumVerifierBound`.
    function authorizeModuleTxWithPqQuorum(
        bytes32 moduleTxHash,
        bytes32 callParamsHash,
        uint64 moduleNonce,
        bytes32 purposeTag,
        uint64 deadline,
        bytes32 signerBinding,
        bytes calldata pqQuorumProof
    ) external override {
        _authorizeTicket(
            moduleTxHash, callParamsHash, moduleNonce, purposeTag, deadline, signerBinding, pqQuorumProof, true
        );
    }

    function _authorizeTicket(
        bytes32 txHash,
        bytes32 callParamsHash,
        uint64 nonceVal,
        bytes32 purposeTag,
        uint64 deadline,
        bytes32 signerBinding,
        bytes calldata pqQuorumProof,
        bool isModuleTx
    ) private {
        _enterLock();
        if (txHash == bytes32(0)) _revert(InvalidSafeTxHash.selector);
        if (callParamsHash == bytes32(0)) _revert(InvalidCallParamsHash.selector);
        if (signerBinding == bytes32(0)) _revert(InvalidSignerBinding.selector);
        if (block.timestamp > deadline) revert ProofExpired(deadline, block.timestamp);
        if (pqQuorumProof.length == 0) _revert(InvalidQuorumProof.selector);
        if (consumedTxHashes[txHash]) revert TxHashAlreadyConsumed(txHash);
        _validateTicketPurpose(purposeTag, true);

        {
            uint64 minNonce = isModuleTx ? moduleTxNonce : _readCurrentSafeNonce();
            if (nonceVal < minNonce) revert StaleSafeNonce(minNonce, nonceVal);
            _requireTicketSlotAvailable(txHash);

            bytes32 actionDigest = isModuleTx
                ? computeModuleTxAuthDigest(txHash, callParamsHash, nonceVal, purposeTag, deadline)
                : computeSafeTxAuthDigest(txHash, callParamsHash, nonceVal, purposeTag, deadline);
            _consumeVerifiedActionDigest(actionDigest, signerBinding, pqQuorumProof);
        }
        _storePqTicket(txHash, isModuleTx ? 1 : 0, nonceVal, deadline, purposeTag, callParamsHash, signerBinding);
        _exitLock();
    }

    /// @inheritdoc ISafeErc8569CoaGuard
    /// @dev Enforces `ICoaRotationGate` (`0x124b7e98`) conservation-of-authority alongside incumbent PQ quorum
    ///      verification before advancing `activeRosterRoot`/`activePolicy`/`councilEpoch` and minting a
    ///      `coaVerified` `PURPOSE_OWNER_ROTATION` ticket for the corresponding Safe owner/threshold mutation.
    function authorizeOwnerMutationWithCoa(
        OwnerMutationRequest calldata req,
        bytes calldata pqQuorumProof,
        bytes calldata coaGateData
    ) external override {
        _enterLock();
        if (coaRotationGate == address(0)) _revert(CoaGateNotConfigured.selector);
        if (!coaGateActivated) _revert(CoaGateNotActivated.selector);
        if (req.safeTxHash == bytes32(0)) _revert(InvalidSafeTxHash.selector);
        if (req.callParamsHash == bytes32(0)) _revert(InvalidCallParamsHash.selector);
        _validateNewCouncilTransition(req.newRosterRoot, req.newPolicy, req.newEpoch);
        if (req.signerBinding == bytes32(0)) _revert(InvalidSignerBinding.selector);
        if (block.timestamp > req.deadline) revert ProofExpired(req.deadline, block.timestamp);
        if (pqQuorumProof.length == 0) _revert(InvalidQuorumProof.selector);
        if (consumedTxHashes[req.safeTxHash]) revert TxHashAlreadyConsumed(req.safeTxHash);

        {
            uint64 minSafeNonce = _readCurrentSafeNonce();
            if (req.safeNonce < minSafeNonce) revert StaleSafeNonce(minSafeNonce, req.safeNonce);
            _requireTicketSlotAvailable(req.safeTxHash);
            _checkCoaGatePreconditions(coaGateData);

            bytes32 actionDigest = computeOwnerMutationCoaDigest(
                req.safeTxHash,
                req.callParamsHash,
                req.safeNonce,
                req.newRosterRoot,
                req.newPolicy,
                req.newEpoch,
                req.deadline,
                keccak256(coaGateData)
            );
            _consumeVerifiedActionDigest(actionDigest, req.signerBinding, pqQuorumProof);
        }

        // Enforce CoA rotation gate BEFORE exposing the new roster/epoch in storage.
        _applyCouncilRotation(
            req.newRosterRoot, req.newPolicy, req.newEpoch, req.signerBinding, req.safeNonce, coaGateData
        );
        _storePqTicket(
            req.safeTxHash,
            2,
            req.safeNonce,
            req.deadline,
            PURPOSE_OWNER_ROTATION,
            req.callParamsHash,
            req.signerBinding
        );
        _exitLock();
    }

    function _validateNewCouncilTransition(bytes32 newRosterRoot, uint256 newPolicy, uint64 newEpoch) private view {
        if (newRosterRoot == bytes32(0)) _revert(InvalidRosterRoot.selector);
        _validatePolicyWord(newPolicy);
        uint64 expectedEpoch = councilEpoch + 1;
        if (newEpoch != expectedEpoch) revert InvalidEpoch(expectedEpoch, newEpoch);
    }

    function _consumeVerifiedActionDigest(bytes32 actionDigest, bytes32 signerBinding, bytes calldata pqQuorumProof)
        private
    {
        if (usedActionDigests[actionDigest]) {
            revert ActionDigestAlreadyUsed(actionDigest);
        }
        if (!_verifyBoundQuorumProof(activeRosterRoot, actionDigest, activePolicy, signerBinding, pqQuorumProof)) {
            _revert(InvalidQuorumProof.selector);
        }
        usedActionDigests[actionDigest] = true;
    }

    function _applyCouncilRotation(
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 newEpoch,
        bytes32 signerBinding,
        uint64 nonceOrSafeNonce,
        bytes calldata coaGateData
    ) private {
        bytes32 previousRosterRoot = activeRosterRoot;
        uint256 previousPolicy = activePolicy;
        if (coaRotationGate != address(0)) {
            _enforceCoaRotationGate(newRosterRoot, newPolicy, coaGateData);
        }
        activeRosterRoot = newRosterRoot;
        activePolicy = newPolicy;
        councilEpoch = newEpoch;

        emit PqCouncilPolicyRotated(
            newEpoch,
            previousRosterRoot,
            newRosterRoot,
            previousPolicy,
            newPolicy,
            coaRotationGate != address(0),
            signerBinding,
            nonceOrSafeNonce
        );
    }

    function _storePqTicket(
        bytes32 txHash,
        uint8 flags,
        uint64 safeNonce,
        uint64 deadline,
        bytes32 purposeTag,
        bytes32 callParamsHash,
        bytes32 signerBinding
    ) private {
        bool isModuleTx = (flags & 1) != 0;
        bool coaVerified = (flags & 2) != 0;
        uint64 ep = councilEpoch;
        PqExecTicket storage t = _pqExecTickets[txHash];
        t.exists = true;
        t.isModuleTx = isModuleTx;
        t.coaVerified = coaVerified;
        t.safeNonce = safeNonce;
        t.deadline = deadline;
        t.authorizedEpoch = ep;
        t.purposeTag = purposeTag;
        t.callParamsHash = callParamsHash;
        t.signerBinding = signerBinding;

        emit SafeTxPqAuthorized(txHash, purposeTag, safeNonce, deadline, ep, signerBinding, isModuleTx, coaVerified);
    }

    /// @inheritdoc ISafeErc8569CoaGuard
    /// @dev Rotates the PQ council policy/roster independently of a Safe owner-set tx. Enforces `ICoaRotationGate`
    ///      when configured and invalidates unconsumed tickets from prior epochs.
    function rotatePqCouncilPolicy(
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 newEpoch,
        uint64 nonce,
        uint64 deadline,
        bytes32 signerBinding,
        bytes calldata pqQuorumProof,
        bytes calldata coaGateData
    ) external override {
        _enterLock();
        if (coaRotationGate != address(0) && !coaGateActivated) {
            _revert(CoaGateNotActivated.selector);
        }
        _validateNewCouncilTransition(newRosterRoot, newPolicy, newEpoch);
        if (signerBinding == bytes32(0)) _revert(InvalidSignerBinding.selector);
        if (block.timestamp > deadline) revert ProofExpired(deadline, block.timestamp);
        if (usedControlNonces[nonce]) revert NonceAlreadyUsed(nonce);
        if (pqQuorumProof.length == 0) _revert(InvalidQuorumProof.selector);

        _checkCoaGatePreconditions(coaGateData);

        {
            bytes32 actionDigest =
                computeRotateCouncilDigest(newEpoch, newRosterRoot, newPolicy, nonce, deadline, keccak256(coaGateData));
            _consumeVerifiedActionDigest(actionDigest, signerBinding, pqQuorumProof);
        }

        usedControlNonces[nonce] = true;
        _applyCouncilRotation(newRosterRoot, newPolicy, newEpoch, signerBinding, nonce, coaGateData);
        _exitLock();
    }

    /// @inheritdoc ISafeErc8569CoaGuard
    /// @dev Irreversible one-way latch: once triggered by PQ quorum (`PURPOSE_ENABLE_PQ_ONLY`), ALL Safe
    ///      transactions (including standard calls/transfers) require ERC-8569 PQ quorum pre-authorization.
    function enablePqRequiredMode(uint64 nonce, uint64 deadline, bytes32 signerBinding, bytes calldata pqQuorumProof)
        external
        override
    {
        _enterLock();
        if (pqRequiredMode) _revert(PqRequiredModeAlreadyEnabled.selector);
        if (signerBinding == bytes32(0)) _revert(InvalidSignerBinding.selector);
        if (block.timestamp > deadline) revert ProofExpired(deadline, block.timestamp);
        if (usedControlNonces[nonce]) revert NonceAlreadyUsed(nonce);
        if (pqQuorumProof.length == 0) _revert(InvalidQuorumProof.selector);

        bytes32 actionDigest = computeEnablePqRequiredDigest(nonce, deadline);
        _consumeVerifiedActionDigest(actionDigest, signerBinding, pqQuorumProof);

        usedControlNonces[nonce] = true;
        pqRequiredMode = true;

        emit PqRequiredModeEnabled(nonce, councilEpoch, signerBinding);
        _exitLock();
    }

    // -------------------------------------------------------------------------
    // ERC-165 & Read-Only Inspection Helpers
    // -------------------------------------------------------------------------

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == SAFE_TRANSACTION_GUARD_INTERFACE_ID
            || interfaceId == SAFE_MODULE_GUARD_INTERFACE_ID || interfaceId == type(ISafeErc8569CoaGuard).interfaceId;
    }

    /// @notice Transient ERC-1271 authorizer for `ICoaRotationGate` (`account() == address(this)`).
    /// @dev Returns `0x1626ba7e` ONLY when called by the pinned `coaRotationGate` during the synchronous
    ///      `ICoaRotationGate.migrate` call inside `_enforceCoaRotationGate` for the single PQ-verified
    ///      `_transientCoaDigest`; returns `0xffffffff` at all other times.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        if (
            address(this) == SELF && msg.sender == coaRotationGate && _inExecution == 2
                && _transientCoaDigest != bytes32(0) && hash == _transientCoaDigest
        ) {
            return ERC1271_MAGIC_VALUE;
        }
        return ERC1271_INVALID_VALUE;
    }

    /// @inheritdoc ISafeErc8569CoaGuard
    /// @dev Returns `false` fail-closed during active Safe execution (`_inExecution != 1`), `DELEGATECALL`,
    ///      expired/prior-epoch tickets, or tickets whose `safeNonce` / `moduleNonce` is already stale.
    function isSafeTxAuthorized(bytes32 safeTxHash) external view override returns (bool) {
        if (address(this) != SELF || _inExecution != 1) return false;
        PqExecTicket storage t = _pqExecTickets[safeTxHash];
        if (!t.exists || consumedTxHashes[safeTxHash]) return false;
        if (t.authorizedEpoch != councilEpoch) return false;
        if (block.timestamp > t.deadline) return false;
        if (t.isModuleTx) {
            if (t.safeNonce < moduleTxNonce) return false;
        } else {
            (bool ok, uint64 curNonce) = _staticCallSelUint64(SAFE, SAFE_READ_GAS_LIMIT, ISafeMinimal.nonce.selector);
            if (!ok || t.safeNonce < curNonce) return false;
        }
        return true;
    }

    /// @notice Returns true while a Safe transaction or control-plane call holds the execution lock.
    function isInExecution() external view returns (bool) {
        return _inExecution != 1;
    }

    /// @notice Returns stored ticket metadata for `txHash`.
    function getPqExecTicket(bytes32 txHash) external view returns (PqExecTicket memory) {
        _checkNoDelegateCall();
        return _pqExecTickets[txHash];
    }

    /// @inheritdoc ISafeErc8569CoaGuard
    function classifySafeOperation(address to, bytes calldata data, uint8 operation)
        external
        view
        override
        returns (uint8)
    {
        _checkNoDelegateCall();
        if (operation > 1) revert InvalidOperation(operation);
        return _classifyOperationCalldata(to, data, operation);
    }

    /// @notice Computes the canonical 6-field domain tuple hash binding `(chainId, address(this), SAFE,
    ///         quorumVerifierCodehash, purposeTag, nonceOrEpoch)`.
    function computeDomainTupleHash(bytes32 purposeTag, uint64 nonceOrEpoch) public view returns (bytes32 digest) {
        _checkNoDelegateCall();
        address safeAddr = SAFE;
        bytes32 qvHash = quorumVerifierCodehash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, chainid())
            mstore(add(ptr, 0x20), address())
            mstore(add(ptr, 0x40), safeAddr)
            mstore(add(ptr, 0x60), qvHash)
            mstore(add(ptr, 0x80), purposeTag)
            mstore(add(ptr, 0xa0), nonceOrEpoch)
            digest := keccak256(ptr, 0xc0)
        }
    }

    /// @notice Computes the canonical call-parameters hash for a Safe transaction.
    function computeSafeCallParamsHash(
        address to,
        uint256 value,
        bytes32 dataHash,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver
    ) external pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, and(to, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x20), value)
            mstore(add(ptr, 0x40), dataHash)
            mstore(add(ptr, 0x60), and(operation, 0xff))
            mstore(add(ptr, 0x80), safeTxGas)
            mstore(add(ptr, 0xa0), baseGas)
            mstore(add(ptr, 0xc0), gasPrice)
            mstore(add(ptr, 0xe0), and(gasToken, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x100), and(refundReceiver, 0xffffffffffffffffffffffffffffffffffffffff))
            digest := keccak256(ptr, 0x120)
        }
    }

    /// @notice Computes the canonical module transaction hash for Safe v1.5.0 `checkModuleTransaction`.
    function computeModuleTxHash(bytes32 callParamsHash, address module, uint64 moduleNonce)
        public
        view
        returns (bytes32 digest)
    {
        _checkNoDelegateCall();
        bytes32 modTag = PURPOSE_MODULE_EXEC;
        address safeAddr = SAFE;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, modTag)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), address())
            mstore(add(ptr, 0x60), safeAddr)
            mstore(add(ptr, 0x80), and(module, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0xa0), moduleNonce)
            mstore(add(ptr, 0xc0), callParamsHash)
            digest := keccak256(ptr, 0xe0)
        }
    }

    function computeSafeTxAuthDigest(
        bytes32 safeTxHash,
        bytes32 callParamsHash,
        uint64 safeNonce,
        bytes32 purposeTag,
        uint64 deadline
    ) public view returns (bytes32 digest) {
        bytes32 domainTuple = computeDomainTupleHash(purposeTag, safeNonce);
        bytes32 committeeHash = _computeCommitteeHash();
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domainTuple)
            mstore(add(ptr, 0x20), safeTxHash)
            mstore(add(ptr, 0x40), callParamsHash)
            mstore(add(ptr, 0x60), deadline)
            mstore(add(ptr, 0x80), committeeHash)
            digest := keccak256(ptr, 0xa0)
        }
    }

    function computeModuleTxAuthDigest(
        bytes32 moduleTxHash,
        bytes32 callParamsHash,
        uint64 moduleNonce,
        bytes32 purposeTag,
        uint64 deadline
    ) public view returns (bytes32 digest) {
        bytes32 domainTuple = computeDomainTupleHash(PURPOSE_MODULE_EXEC, moduleNonce);
        bytes32 committeeHash = _computeCommitteeHash();
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domainTuple)
            mstore(add(ptr, 0x20), purposeTag)
            mstore(add(ptr, 0x40), moduleTxHash)
            mstore(add(ptr, 0x60), callParamsHash)
            mstore(add(ptr, 0x80), deadline)
            mstore(add(ptr, 0xa0), committeeHash)
            digest := keccak256(ptr, 0xc0)
        }
    }

    function computeOwnerMutationCoaDigest(
        bytes32 safeTxHash,
        bytes32 callParamsHash,
        uint64 safeNonce,
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 newEpoch,
        uint64 deadline,
        bytes32 coaGateDataHash
    ) public view returns (bytes32 digest) {
        bytes32 domainTuple = computeDomainTupleHash(PURPOSE_OWNER_ROTATION, safeNonce);
        bytes32 transitionHash = _computeTransitionHash(newEpoch, newRosterRoot, newPolicy);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domainTuple)
            mstore(add(ptr, 0x20), safeTxHash)
            mstore(add(ptr, 0x40), callParamsHash)
            mstore(add(ptr, 0x60), transitionHash)
            mstore(add(ptr, 0x80), deadline)
            mstore(add(ptr, 0xa0), coaGateDataHash)
            digest := keccak256(ptr, 0xc0)
        }
    }

    function computeRotateCouncilDigest(
        uint64 newEpoch,
        bytes32 newRosterRoot,
        uint256 newPolicy,
        uint64 nonce,
        uint64 deadline,
        bytes32 coaGateDataHash
    ) public view returns (bytes32 digest) {
        bytes32 domainTuple = computeDomainTupleHash(PURPOSE_ROTATE_COUNCIL, nonce);
        bytes32 transitionHash = _computeTransitionHash(newEpoch, newRosterRoot, newPolicy);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domainTuple)
            mstore(add(ptr, 0x20), transitionHash)
            mstore(add(ptr, 0x40), deadline)
            mstore(add(ptr, 0x60), coaGateDataHash)
            digest := keccak256(ptr, 0x80)
        }
    }

    function computeEnablePqRequiredDigest(uint64 nonce, uint64 deadline) public view returns (bytes32 digest) {
        bytes32 domainTuple = computeDomainTupleHash(PURPOSE_ENABLE_PQ_ONLY, nonce);
        bytes32 committeeHash = _computeCommitteeHash();
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domainTuple)
            mstore(add(ptr, 0x20), deadline)
            mstore(add(ptr, 0x40), committeeHash)
            digest := keccak256(ptr, 0x60)
        }
    }

    // -------------------------------------------------------------------------
    // Internal Classification, Ticket Enforcement & Digest Helpers
    // -------------------------------------------------------------------------

    function _classifyBySelector(address to, uint256 dataLen, uint32 sel, uint8 operation)
        private
        view
        returns (uint8)
    {
        if (to == SAFE && operation == 0 && dataLen >= 4) {
            if (sel == SEL_SET_GUARD || sel == SEL_SET_MODULE_GUARD) {
                return OP_GUARD_MIGRATION;
            }
            if (
                sel == SEL_ADD_OWNER_WITH_THRESHOLD || sel == SEL_REMOVE_OWNER || sel == SEL_SWAP_OWNER
                    || sel == SEL_CHANGE_THRESHOLD
            ) {
                return OP_OWNER_MUTATION;
            }
            if (sel == SEL_ENABLE_MODULE || sel == SEL_DISABLE_MODULE || sel == SEL_SET_FALLBACK_HANDLER) {
                return OP_HIGH_IMPACT;
            }
            // Any other non-empty self-call invokes Safe's `authorized` context or fallback handler.
            return OP_HIGH_IMPACT;
        }
        if (to == SAFE && dataLen > 0) {
            return OP_HIGH_IMPACT;
        }
        if (to == SELF || (coaRotationGate != address(0) && to == coaRotationGate)) {
            return OP_HIGH_IMPACT;
        }
        if (operation == 1) {
            return OP_HIGH_IMPACT;
        }
        if (pqRequiredMode) {
            return OP_PQ_REQUIRED_ALL;
        }
        return OP_STANDARD;
    }

    function _classifyOperationCalldata(address to, bytes calldata data, uint8 operation) private view returns (uint8) {
        uint32 sel = 0;
        if (data.length >= 4) {
            assembly ("memory-safe") {
                sel := shr(224, calldataload(data.offset))
            }
        }
        return _classifyBySelector(to, data.length, sel, operation);
    }

    function _validateTicketPurpose(bytes32 purposeTag, bool fromStandardAuth) private view {
        if (purposeTag == PURPOSE_SAFE_EXEC || purposeTag == PURPOSE_GUARD_MIGRATION) {
            return;
        }
        if (purposeTag == PURPOSE_OWNER_ROTATION) {
            if (fromStandardAuth && coaRotationGate != address(0)) {
                _revert(CoaGateRequiredForOwnerMutation.selector);
            }
            return;
        }
        revert InvalidPurposeTag(purposeTag);
    }

    function _requireTicketSlotAvailable(bytes32 txHash) private view {
        PqExecTicket storage existing = _pqExecTickets[txHash];
        if (existing.exists && existing.authorizedEpoch == councilEpoch && block.timestamp <= existing.deadline) {
            revert TicketAlreadyActive(txHash);
        }
    }

    function _enforceAndConsumeTicket(
        bytes32 txHash,
        bytes32 callParamsHash,
        uint64 expectedNonce,
        uint8 opClass,
        bool expectModuleTx
    ) private returns (bool consumed, bool allowGuardMigration, bool allowOwnerMutation) {
        if (opClass == OP_STANDARD) {
            return (false, false, false);
        }

        PqExecTicket storage t = _pqExecTickets[txHash];
        if (!t.exists || t.isModuleTx != expectModuleTx || consumedTxHashes[txHash]) {
            revert PqAuthorizationRequired(opClass, txHash);
        }
        if (t.authorizedEpoch != councilEpoch) {
            revert PqTicketEpochMismatch(councilEpoch, t.authorizedEpoch);
        }
        if (block.timestamp > t.deadline) {
            revert PqTicketExpired(t.deadline, block.timestamp);
        }
        if (t.safeNonce != expectedNonce) {
            revert PqTicketNonceMismatch(expectedNonce, t.safeNonce);
        }
        if (t.callParamsHash != callParamsHash) {
            _revert(PqTicketParamsMismatch.selector);
        }

        bytes32 purpose = t.purposeTag;
        if (opClass == OP_GUARD_MIGRATION) {
            if (purpose != PURPOSE_GUARD_MIGRATION) {
                revert PqTicketPurposeMismatch(PURPOSE_GUARD_MIGRATION, purpose);
            }
            allowGuardMigration = true;
        } else if (opClass == OP_OWNER_MUTATION) {
            if (purpose != PURPOSE_OWNER_ROTATION) {
                revert PqTicketPurposeMismatch(PURPOSE_OWNER_ROTATION, purpose);
            }
            if (coaRotationGate != address(0) && !t.coaVerified) {
                _revert(CoaGateRequiredForOwnerMutation.selector);
            }
            allowOwnerMutation = true;
        } else {
            // OP_HIGH_IMPACT or OP_PQ_REQUIRED_ALL: allow PURPOSE_SAFE_EXEC, PURPOSE_GUARD_MIGRATION
            // (for validated guard/singleton migration), or CoA-verified PURPOSE_OWNER_ROTATION
            // (for batched MultiSend owner rotations).
            if (purpose == PURPOSE_GUARD_MIGRATION) {
                allowGuardMigration = true;
            } else if (purpose == PURPOSE_OWNER_ROTATION) {
                if (coaRotationGate != address(0) && !t.coaVerified) {
                    _revert(CoaGateRequiredForOwnerMutation.selector);
                }
                allowOwnerMutation = true;
            } else if (purpose != PURPOSE_SAFE_EXEC) {
                revert PqTicketPurposeMismatch(PURPOSE_SAFE_EXEC, purpose);
            }
        }

        // Single-use consumption BEFORE target execution begins.
        consumedTxHashes[txHash] = true;
        delete _pqExecTickets[txHash];
        return (true, allowGuardMigration, allowOwnerMutation);
    }

    function _hashModuleCallParams(address to, uint256 value, bytes32 dataHash, uint8 operation, address module)
        private
        pure
        returns (bytes32 digest)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, and(to, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x20), value)
            mstore(add(ptr, 0x40), dataHash)
            mstore(add(ptr, 0x60), and(operation, 0xff))
            mstore(add(ptr, 0x80), and(module, 0xffffffffffffffffffffffffffffffffffffffff))
            digest := keccak256(ptr, 0xa0)
        }
    }

    function _computeCommitteeHash() private view returns (bytes32 digest) {
        uint64 ep = councilEpoch;
        bytes32 rRoot = activeRosterRoot;
        uint256 pol = activePolicy;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ep)
            mstore(add(ptr, 0x20), rRoot)
            mstore(add(ptr, 0x40), pol)
            digest := keccak256(ptr, 0x60)
        }
    }

    function _computeTransitionHash(uint64 newEpoch, bytes32 newRosterRoot, uint256 newPolicy)
        private
        view
        returns (bytes32 digest)
    {
        uint64 ep = councilEpoch;
        bytes32 rRoot = activeRosterRoot;
        uint256 pol = activePolicy;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ep)
            mstore(add(ptr, 0x20), newEpoch)
            mstore(add(ptr, 0x40), rRoot)
            mstore(add(ptr, 0x60), pol)
            mstore(add(ptr, 0x80), newRosterRoot)
            mstore(add(ptr, 0xa0), newPolicy)
            digest := keccak256(ptr, 0xc0)
        }
    }

    // -------------------------------------------------------------------------
    // Verifier, CoA Gate & Safe State Returnbomb-Proof Primitives
    // -------------------------------------------------------------------------

    function _verifyBoundQuorumProof(
        bytes32 rosterRoot,
        bytes32 actionDigest,
        uint256 policy,
        bytes32 signerBinding,
        bytes calldata pqProof
    ) private view returns (bool valid) {
        if (signerBinding == bytes32(0)) return false;
        address verifier = quorumVerifier;
        if (verifier.code.length == 0 || verifier.codehash != quorumVerifierCodehash) return false;

        bytes4 sel = IQuorumVerifierBound.verifyQuorumBound.selector;
        uint256 gCap = verifierGasCap;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let pLen := pqProof.length
            let padLen := and(add(pLen, 31), not(31))
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), rosterRoot)
            mstore(add(ptr, 0x24), actionDigest)
            mstore(add(ptr, 0x44), policy)
            mstore(add(ptr, 0x64), signerBinding)
            mstore(add(ptr, 0x84), 0xa0)
            mstore(add(ptr, 0xa4), pLen)
            if padLen {
                mstore(add(add(ptr, 0xa4), padLen), 0)
                calldatacopy(add(ptr, 0xc4), pqProof.offset, pLen)
            }
            mstore(0x00, 0)
            let ok := staticcall(gCap, verifier, ptr, add(0xc4, padLen), 0x00, 0x20)
            valid := and(and(ok, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))
        }
    }

    function _validatePolicyWord(uint256 policyWord) private pure {
        _unpackPolicyWord(policyWord);
    }

    function _unpackPolicyWord(uint256 policyWord) private pure returns (uint256 threshold, uint256 seatCount) {
        if (policyWord == 0 || (policyWord >> 32) != 0) _revert(InvalidPolicy.selector);
        threshold = (policyWord >> 16) & 0xffff;
        seatCount = policyWord & 0xffff;
        if (threshold == 0 || seatCount == 0 || threshold > seatCount || seatCount > 255) {
            _revert(InvalidPolicy.selector);
        }
    }

    function _validateCanonicalCoaPolicy(
        bytes calldata policyBytes,
        bytes32 expectedRosterRoot,
        uint256 expectedPolicyWord
    ) private pure returns (bytes32 ctrlRoot) {
        uint256 pLen = policyBytes.length;
        if (pLen < COA_POLICY_MIN_BYTES || pLen > COA_POLICY_MAX_BYTES) {
            _revert(CoaPolicyInvalidLength.selector);
        }

        {
            bytes32 rosterRoot;
            assembly ("memory-safe") {
                ctrlRoot := calldataload(add(policyBytes.offset, 0x20))
                rosterRoot := calldataload(add(policyBytes.offset, 0x40))
            }
            if (rosterRoot != expectedRosterRoot) _revert(CoaPolicyRosterMismatch.selector);
        }

        uint256 seatCount;
        uint256 progLen;
        {
            (uint256 expThreshold, uint256 expSeats) = _unpackPolicyWord(expectedPolicyWord);
            uint256 progWord;
            assembly ("memory-safe") {
                seatCount := byte(0, calldataload(add(policyBytes.offset, 96)))
            }
            if (seatCount == 0 || seatCount != expSeats) _revert(CoaPolicyConfigMismatch.selector);

            uint256 progStart = 97 + seatCount;
            if (pLen <= progStart) _revert(CoaPolicyConfigMismatch.selector);
            progLen = pLen - progStart;
            assembly ("memory-safe") {
                progWord := calldataload(add(policyBytes.offset, progStart))
            }
            bool validProg = (progLen == 4 && (progWord >> 224) == (0x01030000 | (expThreshold << 8) | expSeats))
                || (expThreshold == 1 && expSeats == 1 && progLen == 2 && (progWord >> 240) == 0x0100);
            if (!validProg) _revert(CoaPolicyConfigMismatch.selector);
        }

        bool rootsMatch;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let paddedSeats := and(add(seatCount, 31), not(31))
            let totalLen := add(0xe0, paddedSeats)
            for { let off := 0 } lt(off, totalLen) { off := add(off, 0x20) } {
                mstore(add(ptr, off), 0)
            }
            calldatacopy(add(ptr, 0xa0), add(policyBytes.offset, 97), seatCount)
            mstore(add(ptr, 0x60), 0x20)
            mstore(add(ptr, 0x80), seatCount)
            let ctrlOk := eq(ctrlRoot, keccak256(add(ptr, 0x60), add(0x40, paddedSeats)))

            mstore(ptr, calldataload(add(policyBytes.offset, 0x40)))
            mstore(add(ptr, 0x20), seatCount)
            mstore(add(ptr, 0x40), 0x80)
            mstore(add(ptr, 0x60), add(0xa0, paddedSeats))
            let progTail := add(ptr, add(0xa0, paddedSeats))
            mstore(progTail, progLen)
            calldatacopy(add(progTail, 0x20), add(policyBytes.offset, add(97, seatCount)), progLen)
            let execOk := eq(calldataload(policyBytes.offset), keccak256(ptr, totalLen))
            rootsMatch := and(ctrlOk, execOk)
        }
        if (!rootsMatch) {
            _revert(CoaPolicyInvalidRoots.selector);
        }
    }

    function _decodeThreeBytesCalldata(bytes calldata data)
        private
        pure
        returns (bytes calldata a, bytes calldata b, bytes calldata c)
    {
        uint256 dLen = data.length;
        if (dLen < 0x60) _revert(ICoaRotationGate.InvalidEncoding.selector);
        a = _sliceDynBytes(data, 0x00, dLen);
        b = _sliceDynBytes(data, 0x20, dLen);
        c = _sliceDynBytes(data, 0x40, dLen);
    }

    function _sliceDynBytes(bytes calldata data, uint256 headOff, uint256 dLen)
        private
        pure
        returns (bytes calldata out)
    {
        uint256 relOff;
        uint256 segLen;
        assembly ("memory-safe") {
            relOff := calldataload(add(data.offset, headOff))
        }
        if (relOff < 0x60 || relOff > dLen - 0x20) {
            _revert(ICoaRotationGate.InvalidEncoding.selector);
        }
        assembly ("memory-safe") {
            segLen := calldataload(add(data.offset, relOff))
        }
        uint256 start = relOff + 0x20;
        if (segLen > dLen - start) _revert(ICoaRotationGate.InvalidEncoding.selector);
        out = data[start:start + segLen];
    }

    function _readCoaGateState(address gate, uint256 gasCap)
        private
        view
        returns (bool ok, uint64 gateEpoch, bytes32 policyHash, bytes32 controlRoot)
    {
        bool okEpoch;
        bool okHash;
        bool okCtrl;
        (okEpoch, gateEpoch) = _staticCallSelUint64(gate, gasCap, ICoaRotationGate.epoch.selector);
        (okHash, policyHash) = _staticCallSelBytes32(gate, gasCap, ICoaRotationGate.activePolicyHash.selector);
        (okCtrl, controlRoot) = _staticCallSelBytes32(gate, gasCap, ICoaRotationGate.controlDomainsRoot.selector);
        ok = okEpoch && okHash && okCtrl;
    }

    function _assertCoaGateAndVerifierIntact() private view {
        address gate = coaRotationGate;
        address ver = _coaPolicyVerifier;
        if (
            gate.code.length == 0 || gate.codehash != coaRotationGateCodehash || ver.code.length == 0
                || ver.codehash != _coaPolicyVerifierCodehash
        ) {
            _revert(CoaGateCodehashMismatch.selector);
        }
    }

    function _checkCoaGatePreconditions(bytes calldata coaGateData) private view {
        address gate = coaRotationGate;
        if (gate == address(0)) {
            if (coaGateData.length != 0) _revert(UnexpectedCoaGateData.selector);
        } else {
            if (!coaGateActivated) _revert(CoaGateNotActivated.selector);
            if (coaGateData.length == 0) _revert(MissingCoaGateData.selector);
            _assertCoaGateAndVerifierIntact();
        }
    }

    function _enforceCoaRotationGate(
        bytes32 expectedNewRosterRoot,
        uint256 expectedNewPolicyWord,
        bytes calldata coaGateData
    ) private {
        (bytes calldata oldPolicy, bytes calldata newPolicyBytes, bytes calldata authWitness) =
            _decodeThreeBytesCalldata(coaGateData);

        _validateCanonicalCoaPolicy(oldPolicy, activeRosterRoot, activePolicy);
        bytes32 newPolicyControlRoot =
            _validateCanonicalCoaPolicy(newPolicyBytes, expectedNewRosterRoot, expectedNewPolicyWord);

        if (keccak256(oldPolicy) != _syncedCoaPolicyHash) {
            _revert(CoaGateMigrationCheckFailed.selector);
        }
        if (authWitness.length < 8) {
            _revert(ICoaRotationGate.Unauthorized.selector);
        }

        address gate = coaRotationGate;
        uint64 expectedOldEpoch = councilEpoch;
        {
            (bool okBefore, uint64 gateEpochBefore) =
                _staticCallSelUint64(gate, coaGateGasCap, ICoaRotationGate.epoch.selector);
            if (!okBefore || gateEpochBefore != expectedOldEpoch) {
                _revert(CoaGateMigrationCheckFailed.selector);
            }
        }

        bytes32 expectedHash = keccak256(newPolicyBytes);
        bytes32 migDigest;
        {
            bool okDigest;
            bytes4 migSel = ICoaRotationGate.migrationDigest.selector;
            uint256 gCap = coaGateGasCap;
            uint64 validUntil = uint64(bytes8(authWitness[:8]));
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, migSel)
                mstore(add(ptr, 0x04), expectedHash)
                mstore(add(ptr, 0x24), validUntil)
                mstore(0x00, 0)
                let ok := staticcall(gCap, gate, ptr, 0x44, 0x00, 0x20)
                okDigest := and(ok, eq(returndatasize(), 0x20))
                if okDigest { migDigest := mload(0x00) }
            }
            if (!okDigest || migDigest == bytes32(0)) {
                _revert(CoaGateMigrationCheckFailed.selector);
            }
        }

        _transientCoaDigest = migDigest;
        _callCoaGateMigrate(gate, coaGateGasCap, coaGateData);
        _transientCoaDigest = bytes32(0);

        _assertCoaGateAndVerifierIntact();
        {
            (bool okAfter, uint64 gateEpochAfter, bytes32 installedHash, bytes32 installedControlRoot) =
                _readCoaGateState(gate, coaGateGasCap);
            if (
                !okAfter || gateEpochAfter != expectedOldEpoch + 1 || installedHash != expectedHash
                    || installedControlRoot != newPolicyControlRoot
            ) {
                _revert(CoaGateMigrationCheckFailed.selector);
            }
        }
        _syncedCoaPolicyHash = expectedHash;
    }

    function _callCoaGateMigrate(address gate, uint256 gCap, bytes calldata coaGateData) private {
        bytes4 sel = ICoaRotationGate.migrate.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let cLen := coaGateData.length
            mstore(ptr, sel)
            calldatacopy(add(ptr, 0x04), coaGateData.offset, cLen)
            let ok := call(gCap, gate, 0, ptr, add(0x04, cLen), 0, 0)
            if iszero(ok) {
                let rds := returndatasize()
                returndatacopy(ptr, 0, rds)
                revert(ptr, rds)
            }
        }
    }

    function _enterActiveExecution(bytes32 txHash, bool allowGuardMigration, bool allowOwnerMutation, bool isModule)
        private
    {
        (bool okSingleton, address singletonBefore) = _readSafeGuardSlot(bytes32(0));
        if (!okSingleton || singletonBefore == address(0)) _revert(SafeStateReadFailed.selector);

        (bool okModSlot, address modGuardBefore) = _readSafeGuardSlot(SAFE_MODULE_GUARD_STORAGE_SLOT);
        if (!okModSlot) _revert(SafeStateReadFailed.selector);

        (bytes32 ownersHashBefore,) = _readSafeOwnersConfigHash();

        _inExecution = 2;
        _activeTxHash = txHash;
        _activeGuardMigrationAllowed = allowGuardMigration;
        _activeOwnerMutationAllowed = allowOwnerMutation;
        _activeIsModule = isModule;
        _activeModuleGuardBefore = isModule ? SELF : modGuardBefore;
        _activeSingletonBefore = singletonBefore;
        _activeOwnersHashBefore = ownersHashBefore;
    }

    function _fetchAndClearActiveExecution(bytes32 txHash, bool success, bool isModule) private {
        bool allowGuardMigration = _activeGuardMigrationAllowed;
        bool allowOwnerMutation = _activeOwnerMutationAllowed;
        address modGuardBefore = _activeModuleGuardBefore;
        address singletonBefore = _activeSingletonBefore;
        bytes32 ownersHashBefore = _activeOwnersHashBefore;

        _inExecution = 1;
        _activeTxHash = bytes32(0);
        _activeGuardMigrationAllowed = false;
        _activeOwnerMutationAllowed = false;
        _activeIsModule = false;
        _activeModuleGuardBefore = address(0);
        _activeSingletonBefore = address(0);
        _activeOwnersHashBefore = bytes32(0);

        {
            (bool okSingleton, address singletonAfter) = _readSafeGuardSlot(bytes32(0));
            (bool okGuard, address guardAfter) = _readSafeGuardSlot(SAFE_GUARD_STORAGE_SLOT);
            (bool okMod, address modGuardAfter) = _readSafeGuardSlot(SAFE_MODULE_GUARD_STORAGE_SLOT);
            if (!okSingleton || !okGuard || !okMod) _revert(SafeStateReadFailed.selector);

            if (!allowGuardMigration) {
                if (singletonAfter != singletonBefore) {
                    revert GuardTamperingDetected(singletonBefore, singletonAfter);
                }
                if (guardAfter != SELF) {
                    revert GuardTamperingDetected(SELF, guardAfter);
                }
                if (modGuardAfter != modGuardBefore) {
                    revert GuardTamperingDetected(modGuardBefore, modGuardAfter);
                }
            } else {
                if (
                    singletonAfter == address(0) || singletonAfter.code.length == 0
                        || _hasBanned0xefPrefix(singletonAfter)
                ) {
                    revert InvalidMigrationTarget(singletonAfter);
                }
                _validateMigratedGuardTarget(guardAfter, SAFE_TRANSACTION_GUARD_INTERFACE_ID);
                if (modGuardBefore != address(0) || modGuardAfter != address(0)) {
                    _validateMigratedGuardTarget(modGuardAfter, SAFE_MODULE_GUARD_INTERFACE_ID);
                }
            }
        }

        (bytes32 ownersHashAfter, uint256 thresholdAfter) = _readSafeOwnersConfigHash();
        if (!allowOwnerMutation) {
            if (ownersHashAfter != ownersHashBefore) {
                revert UnauthorizedOwnerOrThresholdMutation(ownersHashBefore, ownersHashAfter);
            }
        } else if (coaRotationGate != address(0)) {
            (uint256 expectedThreshold,) = _unpackPolicyWord(activePolicy);
            if (thresholdAfter != expectedThreshold) {
                _revert(CoaPolicyConfigMismatch.selector);
            }
        }

        emit SafeTxAfterExecutionVerified(txHash, success, isModule, allowGuardMigration);
    }

    function _validateMigratedGuardTarget(address candidate, bytes4 requiredInterfaceId) private view {
        if (candidate == address(0) || candidate.code.length == 0) {
            revert InvalidMigrationTarget(candidate);
        }
        if (_hasBanned0xefPrefix(candidate)) revert Banned0xefTarget(candidate);
        if (!_supportsErc165Interface(candidate, requiredInterfaceId)) {
            revert InvalidMigrationTarget(candidate);
        }
        if (pqRequiredMode && candidate != SELF) {
            if (!_staticCallSelBool32(candidate, ERC165_GAS_LIMIT, this.pqRequiredMode.selector)) {
                revert PqRequiredModeDowngradeForbidden(candidate);
            }
        }
    }

    function _readSafeOwnersConfigHash() private view returns (bytes32 ownersHash, uint256 threshold) {
        (bool okThr, uint64 thr64) = _staticCallSelUint64(SAFE, SAFE_READ_GAS_LIMIT, ISafeMinimal.getThreshold.selector);
        if (!okThr || thr64 == 0) _revert(SafeStateReadFailed.selector);
        threshold = uint256(thr64);

        address safeAddr = SAFE;
        bytes4 ownersSel = ISafeMinimal.getOwners.selector;
        uint256 maxBytes = 64 + (MAX_SAFE_OWNERS * 32);
        bool valid = false;
        assembly ("memory-safe") {
            mstore(0x00, ownersSel)
            let ptr := mload(0x40)
            let ok := staticcall(SAFE_OWNERS_GAS_LIMIT, safeAddr, 0x00, 0x04, ptr, maxBytes)
            let rds := returndatasize()
            if and(and(ok, iszero(lt(rds, 0x60))), and(iszero(gt(rds, maxBytes)), iszero(and(rds, 0x1f)))) {
                let off := mload(ptr)
                let len := mload(add(ptr, 0x20))
                if and(eq(off, 0x20), and(iszero(lt(len, threshold)), eq(add(0x40, shl(5, len)), rds))) {
                    let allClean := 1
                    for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                        let w := mload(add(add(ptr, 0x40), shl(5, i)))
                        if or(iszero(eq(shr(160, w), 0)), lt(w, 2)) {
                            allClean := 0
                        }
                    }
                    if allClean {
                        mstore(ptr, threshold)
                        ownersHash := keccak256(ptr, rds)
                        valid := 1
                    }
                }
            }
        }
        if (!valid) _revert(SafeStateReadFailed.selector);
    }

    function _readCurrentSafeNonce() private view returns (uint64) {
        (bool ok, uint64 currentNonce) = _staticCallSelUint64(SAFE, SAFE_READ_GAS_LIMIT, ISafeMinimal.nonce.selector);
        if (!ok) _revert(SafeStateReadFailed.selector);
        return currentNonce;
    }

    function _readExecutedSafeNonce() private view returns (uint64) {
        uint64 postIncrementNonce = _readCurrentSafeNonce();
        if (postIncrementNonce == 0) _revert(InvalidSafeNonce.selector);
        return postIncrementNonce - 1;
    }

    function _hashSafeCallParamsFromCheckTx(bytes32 dataHash) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0x04, 0x120)
            mstore(add(ptr, 0x40), dataHash)
            digest := keccak256(ptr, 0x120)
        }
    }

    function _querySafeTxHashFromCheckTx(bytes calldata data, uint64 safeNonce) private view returns (bytes32 txHash) {
        address safeAddr = SAFE;
        bytes4 sel = ISafeMinimal.getTransactionHash.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let dLen := data.length
            let padLen := and(add(dLen, 31), not(31))
            mstore(ptr, sel)
            calldatacopy(add(ptr, 0x04), 0x04, 0x120)
            mstore(add(ptr, 0x44), 0x140)
            mstore(add(ptr, 0x124), safeNonce)
            mstore(add(ptr, 0x144), dLen)
            if padLen {
                mstore(add(add(ptr, 0x144), padLen), 0)
                calldatacopy(add(ptr, 0x164), data.offset, dLen)
            }
            mstore(0x00, 0)
            let callOk := staticcall(SAFE_HASH_GAS_LIMIT, safeAddr, ptr, add(0x164, padLen), 0x00, 0x20)
            if and(callOk, eq(returndatasize(), 0x20)) { txHash := mload(0x00) }
        }
        if (txHash == bytes32(0)) _revert(SafeStateReadFailed.selector);
    }

    function _readSafeGuardSlot(bytes32 slot) private view returns (bool answered, address guardAddr) {
        address safeAddr = SAFE;
        bytes4 getStorageSel = ISafeMinimal.getStorageAt.selector;
        bytes32 word;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, getStorageSel)
            mstore(add(ptr, 0x04), slot)
            mstore(add(ptr, 0x24), 1)
            let outPtr := add(ptr, 0x44)
            mstore(outPtr, 0)
            mstore(add(outPtr, 0x20), 0)
            mstore(add(outPtr, 0x40), 0)
            let ok := staticcall(SAFE_READ_GAS_LIMIT, safeAddr, ptr, 0x44, outPtr, 0x60)
            let off := mload(outPtr)
            let len := mload(add(outPtr, 0x20))
            answered := and(and(ok, eq(returndatasize(), 0x60)), and(eq(off, 0x20), eq(len, 0x20)))
            if answered { word := mload(add(outPtr, 0x40)) }
        }
        if (!answered) return (false, address(0));
        uint256 raw = uint256(word);
        if (raw >> 160 != 0) return (false, address(0));
        return (true, address(uint160(raw)));
    }

    function _erc165Word(address target, bytes4 id) private view returns (bool answered, uint256 word) {
        bytes4 sel = IERC165.supportsInterface.selector;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            mstore(0x04, id)
            let ok := staticcall(ERC165_GAS_LIMIT, target, 0x00, 0x24, 0x00, 0x20)
            answered := and(ok, eq(returndatasize(), 0x20))
            if answered { word := mload(0x00) }
        }
    }

    function _supportsErc165Interface(address target, bytes4 interfaceId) private view returns (bool) {
        (bool ok1, uint256 w1) = _erc165Word(target, IERC165.supportsInterface.selector);
        if (!ok1 || w1 != 1) return false;
        (bool ok2, uint256 w2) = _erc165Word(target, 0xffffffff);
        if (!ok2 || w2 != 0) return false;
        (bool ok3, uint256 w3) = _erc165Word(target, interfaceId);
        return ok3 && w3 == 1;
    }

    /// @dev Returnbomb-proof 0-arg `STATICCALL`: caps copied output at 32 bytes and requires exact `returndatasize() == 32`.
    function _staticCallSelWord(address target, uint256 gasLimit, bytes4 sel)
        private
        view
        returns (bool answered, uint256 word)
    {
        assembly ("memory-safe") {
            mstore(0x00, sel)
            let ok := staticcall(gasLimit, target, 0x00, 0x04, 0x00, 0x20)
            answered := and(ok, eq(returndatasize(), 0x20))
            if answered { word := mload(0x00) }
        }
    }

    /// @dev Returnbomb-proof 0-arg `STATICCALL` accepting ONLY canonical `uint256(1)`.
    function _staticCallSelBool32(address target, uint256 gasLimit, bytes4 sel) private view returns (bool) {
        (bool answered, uint256 word) = _staticCallSelWord(target, gasLimit, sel);
        return answered && word == 1;
    }

    /// @dev Returnbomb-proof 0-arg `STATICCALL` decoding a canonical 32-byte `uint64` (zero dirty high bits).
    function _staticCallSelUint64(address target, uint256 gasLimit, bytes4 sel)
        private
        view
        returns (bool answered, uint64 value)
    {
        uint256 word;
        (answered, word) = _staticCallSelWord(target, gasLimit, sel);
        if (!answered || word >= (uint256(1) << 64)) return (false, 0);
        value = uint64(word);
    }

    /// @dev Returnbomb-proof 0-arg `STATICCALL` decoding a canonical 32-byte `address` (zero dirty high bits).
    function _staticCallSelAddress(address target, uint256 gasLimit, bytes4 sel)
        private
        view
        returns (bool answered, address value)
    {
        uint256 word;
        (answered, word) = _staticCallSelWord(target, gasLimit, sel);
        if (!answered || (word >> 160) != 0) return (false, address(0));
        value = address(uint160(word));
    }

    /// @dev Returnbomb-proof 0-arg `STATICCALL` decoding an exact 32-byte `bytes32`.
    function _staticCallSelBytes32(address target, uint256 gasLimit, bytes4 sel)
        private
        view
        returns (bool answered, bytes32 value)
    {
        uint256 word;
        (answered, word) = _staticCallSelWord(target, gasLimit, sel);
        if (!answered) return (false, bytes32(0));
        value = bytes32(word);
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
