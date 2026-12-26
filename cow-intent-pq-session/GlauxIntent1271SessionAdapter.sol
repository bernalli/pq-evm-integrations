// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title Minimal ERC-165 interface (0x01ffc9a7)
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title Minimal ERC-1271 contract signature validation interface (0x1626ba7e)
interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
}

/// @title Minimal ERC-7913 signature verifier interface (0x024ad318)
interface IERC7913Verifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @title Minimal CanaryMesh migration guard view interface
/// @notice Compatible with IPqMigrationGuard (`0 = ACTIVE`, `1 = SOFT_QUARANTINE`, `2 = PQ_ONLY`).
interface IPqMigrationGuard {
    function quarantineState(address account) external view returns (uint8);
}

/// @title IAgentGuardHook (ERC-165 ID: 0x15666e5c)
/// @notice Execution-phase per-asset budget and PQ global-freeze hook interface.
interface IAgentGuardHook {
    function reserveExecutionBudget(address account, address asset, uint256 fragmentId, uint256 amount)
        external
        returns (bytes32 reservationId);

    function commitExecutionBudget(bytes32 reservationId, uint256 actualAmount) external;

    function rollbackExecutionBudget(bytes32 reservationId) external;

    function freezeAllFragments(uint256 killSwitchNonce, bytes calldata rootPqSignature) external;

    function revokeFragment(uint256 fragmentId, uint256 killSwitchNonce, bytes calldata rootPqSignature) external;

    function isGlobalFrozen() external view returns (bool);

    function isFragmentRevoked(uint256 fragmentId) external view returns (bool);
}

/// @title GlauxIntent1271SessionAdapter
/// @notice Bounded ERC-1271 session-key adapter for DEX intent protocols (CoW, UniswapX, 1inch Fusion+, ERC-7683).
/// @dev Solves off-chain solver ERC-1271 gas limits (e.g. 150,000 gas default in cow_rs vs ~832k direct SLH-DSA)
///      by verifying short-lived, receiver- and pair-bounded secp256k1 session keys (estimated ~35k-50k gas,
///      unmeasured on-chain) while preserving O(1) 1-tx post-quantum revocation (`bumpIntentEpoch` /
///      `bumpIntentEpochWithPqProof` incrementing both `currentIntentEpoch` and `sessionKeyGeneration` and
///      latching `pqQuarantineLocked`), fail-closed quarantine checks (`04-canarymesh` / `03-erc-agentguard`
///      `0x15666e5c`), and strict PQ root-key isolation.
///      Unaudited offline prototype for evaluation and testnets only; do not use with real funds.
contract GlauxIntent1271SessionAdapter is IERC165, IERC1271 {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------

    bytes4 public constant MAGIC_VALUE = 0x1626ba7e;
    bytes4 public constant INVALID_SIGNATURE = 0xffffffff;
    bytes4 public constant ERC7913_MAGIC = 0x024ad318;
    bytes4 public constant AGENT_GUARD_HOOK_INTERFACE_ID = 0x15666e5c;

    /// @dev secp256k1 curve order n and n / 2 for strict EIP-2 / low-s malleability enforcement.
    uint256 public constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 public constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev Exact ABI-encoded length of `(IntentOrder, bytes32 r, bytes32 s, uint8 v)` = 14 * 32 bytes.
    uint256 public constant SIGNATURE_PAYLOAD_LENGTH = 448;

    /// @dev Bounded gas limit forwarded to external view quarantine guards to prevent OOG griefing.
    uint256 public constant GUARD_STATICCALL_GAS_CAP = 50_000;

    /// @dev Default ceiling on per-key session lifetime (`validUntil <= block.timestamp + maxSessionDuration`).
    uint64 public constant DEFAULT_MAX_SESSION_DURATION = 7 days;

    /// @dev EIP-7702 delegation designator 2-byte prefix (`0xef01`), forbidden on pinned verifiers/guards.
    uint256 private constant EIP7702_PREFIX = 0xef01;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant NAME_HASH = keccak256("GlauxIntent1271SessionAdapter");
    bytes32 public constant VERSION_HASH = keccak256("1");

    bytes32 public constant INTENT_ORDER_TYPEHASH = keccak256(
        "IntentOrder(uint256 chainId,address settlementContract,address sellToken,address buyToken,address receiver,uint256 maxSellAmount,uint256 minBuyAmount,uint64 deadline,uint64 intentEpoch,uint256 nonce,address sessionKey)"
    );

    bytes32 public constant PQ_BUMP_EPOCH_TAG = keccak256("GLAUX-INTENT-1271-BUMP-EPOCH-V1");
    bytes32 public constant PQ_UNPAUSE_TAG = keccak256("GLAUX-INTENT-1271-UNPAUSE-V1");

    // -------------------------------------------------------------------------
    // Types
    // -------------------------------------------------------------------------

    struct IntentOrder {
        uint256 chainId;
        address settlementContract;
        address sellToken;
        address buyToken;
        address receiver;
        uint256 maxSellAmount;
        uint256 minBuyAmount;
        uint64 deadline;
        uint64 intentEpoch;
        uint256 nonce;
        address sessionKey;
    }

    struct SessionKeyInfo {
        bool active;
        uint64 validUntil;
    }

    struct PairBound {
        bool enabled;
        uint64 maxSessionExpiry;
        uint256 maxSellAmount;
        uint256 minBuyAmount;
        uint256 minRateWad;
    }

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error ZeroAddress();
    error ZeroHash();
    error UnauthorizedCaller();
    error DelegatedCallForbidden();
    error InterfaceIdMismatch();
    error NotAContract(address target);
    error Eip7702TargetForbidden(address target);
    error UnsupportedInterface(address target, bytes4 interfaceId);
    error InvalidPairBound();
    error InvalidSessionDuration();
    error InvalidSessionExpiry(uint64 validUntil, uint256 currentTimestamp, uint64 maxDuration);
    error PqRootKeyReuseForbidden();
    error SessionKeyAlreadyRevoked(address sessionKey);
    error PqQuarantineUnpauseRequired();
    error PqVerifierNotConfigured();
    error PqVerifierCodehashMismatch();
    error EpochMismatch(uint64 expectedEpoch, uint64 actualEpoch);
    error AuthorizationExpired(uint64 deadline, uint256 currentTimestamp);
    error PqNonceAlreadyUsed(uint256 pqNonce);
    error InvalidPqRootKey();
    error InvalidPqSignature();

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event SessionKeyRegistered(
        address indexed sessionKey, bytes32 indexed keyMaterialHash, uint64 indexed generation, uint64 validUntil
    );
    event SessionKeyRevoked(address indexed sessionKey, address indexed caller);
    event SettlementAllowanceSet(address indexed settlement, bool allowed);
    event ReceiverAllowanceSet(address indexed receiver, bool allowed);
    event MaxSessionDurationSet(uint64 maxSessionDuration);
    event PairBoundSet(
        address indexed sellToken,
        address indexed buyToken,
        bool enabled,
        uint256 maxSellAmount,
        uint256 minBuyAmount,
        uint64 maxSessionExpiry,
        uint256 minRateWad
    );
    event MaxSellPerTokenSet(address indexed sellToken, uint256 maxSellAmount);
    event IntentEpochBumped(uint64 indexed newEpoch, uint64 indexed newSessionKeyGeneration, address indexed caller);
    event LocalQuarantinePausedSet(bool paused, bool pqLocked, address indexed caller);
    event MigrationGuardSet(address indexed guard);
    event AgentGuardHookSet(address indexed hook);

    // -------------------------------------------------------------------------
    // Immutables
    // -------------------------------------------------------------------------

    address private immutable SELF;
    address public immutable account;
    address public immutable pqEscapeAuthority;
    bytes32 public immutable pqRootKeyHash;
    address public immutable pqVerifier;
    bytes32 public immutable pqVerifierCodehash;

    uint256 private immutable CACHED_CHAIN_ID;
    bytes32 private immutable CACHED_DOMAIN_SEPARATOR;

    // -------------------------------------------------------------------------
    // Storage (Slot 0 packed for cheap isValidSignature cold reads)
    // -------------------------------------------------------------------------

    bool public localQuarantinePaused;
    bool public pqQuarantineLocked;
    uint64 public currentIntentEpoch;
    uint64 public sessionKeyGeneration;

    address public migrationGuard;
    uint64 public maxSessionDuration;

    address public agentGuardHook;

    mapping(address => bool) public allowedSettlements;
    mapping(address => bool) public allowedReceivers;
    mapping(uint64 => mapping(address => SessionKeyInfo)) public sessionKeys;
    mapping(address => bool) public revokedSessionKeys;
    mapping(bytes32 => PairBound) public pairBounds;
    mapping(address => uint256) public maxSellPerToken;
    mapping(uint256 => bool) public usedPqNonces;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyAccount() {
        if (address(this) != SELF) revert DelegatedCallForbidden();
        if (msg.sender != account) revert UnauthorizedCaller();
        if (pqQuarantineLocked) revert PqQuarantineUnpauseRequired();
        _;
    }

    modifier onlyAccountOrPqEscape() {
        if (address(this) != SELF) revert DelegatedCallForbidden();
        if (msg.sender != account && msg.sender != pqEscapeAuthority) {
            revert UnauthorizedCaller();
        }
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /// @param account_ Smart account governed by this adapter.
    /// @param pqEscapeAuthority_ PQ-authenticated recovery/escape authority allowed to bump epoch or latch pause.
    /// @param pqRootKeyHash_ Non-zero hash of the account's PQ root public key (never reusable as a session key).
    /// @param pqVerifier_ Optional codehash-pinned ERC-7913 PQ verifier (`address(0)` disables direct proof path).
    ///        Must be a non-upgradeable contract (pinning a proxy codehash pins only proxy bytecode, not logic).
    constructor(address account_, address pqEscapeAuthority_, bytes32 pqRootKeyHash_, address pqVerifier_) {
        if (account_ == address(0) || pqEscapeAuthority_ == address(0)) {
            revert ZeroAddress();
        }
        if (pqRootKeyHash_ == bytes32(0)) revert ZeroHash();
        if (type(IAgentGuardHook).interfaceId != AGENT_GUARD_HOOK_INTERFACE_ID) {
            revert InterfaceIdMismatch();
        }

        bytes32 verifierHash = bytes32(0);
        if (pqVerifier_ != address(0)) {
            _requireValidContract(pqVerifier_);
            if (!_supportsErc165(pqVerifier_, ERC7913_MAGIC)) {
                revert UnsupportedInterface(pqVerifier_, ERC7913_MAGIC);
            }
            verifierHash = pqVerifier_.codehash;
        }

        SELF = address(this);
        account = account_;
        pqEscapeAuthority = pqEscapeAuthority_;
        pqRootKeyHash = pqRootKeyHash_;
        pqVerifier = pqVerifier_;
        pqVerifierCodehash = verifierHash;

        currentIntentEpoch = 1;
        sessionKeyGeneration = 1;
        maxSessionDuration = DEFAULT_MAX_SESSION_DURATION;
        CACHED_CHAIN_ID = block.chainid;
        CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator(block.chainid);
    }

    // -------------------------------------------------------------------------
    // ERC-165 & EIP-712 Helpers
    // -------------------------------------------------------------------------

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IERC1271).interfaceId;
    }

    function domainSeparator() public view returns (bytes32) {
        if (block.chainid == CACHED_CHAIN_ID) {
            return CACHED_DOMAIN_SEPARATOR;
        }
        return _buildDomainSeparator(block.chainid);
    }

    function hashIntentOrder(IntentOrder memory order) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                INTENT_ORDER_TYPEHASH,
                order.chainId,
                order.settlementContract,
                order.sellToken,
                order.buyToken,
                order.receiver,
                order.maxSellAmount,
                order.minBuyAmount,
                order.deadline,
                order.intentEpoch,
                order.nonce,
                order.sessionKey
            )
        );
    }

    function computeIntentDigest(IntentOrder memory order) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), hashIntentOrder(order)));
    }

    function pairKey(address sellToken, address buyToken) public pure returns (bytes32) {
        return keccak256(abi.encode(sellToken, buyToken));
    }

    function computePqBumpEpochDigest(uint64 expectedEpoch, uint64 deadline, uint256 pqNonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(PQ_BUMP_EPOCH_TAG, block.chainid, account, address(this), expectedEpoch, deadline, pqNonce)
        );
    }

    function computePqUnpauseDigest(uint64 expectedEpoch, uint64 deadline, uint256 pqNonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(PQ_UNPAUSE_TAG, block.chainid, account, address(this), expectedEpoch, deadline, pqNonce)
        );
    }

    function getSessionKeyInfo(address sessionKey) external view returns (SessionKeyInfo memory) {
        return sessionKeys[sessionKeyGeneration][sessionKey];
    }

    // -------------------------------------------------------------------------
    // Quarantine & Global Freeze Integration
    // -------------------------------------------------------------------------

    /// @notice Returns true if classical intent signing is halted by DELEGATECALL context mismatch,
    ///         local pause, a bound CanaryMesh migration guard (`state != 0`), or an AgentGuard hook
    ///         (`0x15666e5c`, `isGlobalFrozen() == true`). Fails closed without reverting on any
    ///         external revert, empty/EIP-7702 code, malformed return data, or returnbomb.
    function pausedByQuarantine() public view returns (bool) {
        if (address(this) != SELF || localQuarantinePaused) {
            return true;
        }

        address mg = migrationGuard;
        if (mg != address(0)) {
            (bool ok, bytes32 word) = _staticcallWord(
                mg, abi.encodeCall(IPqMigrationGuard.quarantineState, (account)), GUARD_STATICCALL_GAS_CAP
            );
            if (!ok || uint256(word) != 0) {
                return true;
            }
        }

        address ag = agentGuardHook;
        if (ag != address(0)) {
            (bool ok, bytes32 word) =
                _staticcallWord(ag, abi.encodeCall(IAgentGuardHook.isGlobalFrozen, ()), GUARD_STATICCALL_GAS_CAP);
            if (!ok || uint256(word) != 0) {
                return true;
            }
        }

        return false;
    }

    // -------------------------------------------------------------------------
    // ERC-1271 Verification (estimated ~35k-50k gas, unmeasured on-chain)
    // -------------------------------------------------------------------------

    /// @notice Validates a bounded DEX intent order signed by an active, unexpired classical session key.
    /// @dev `signature` MUST be canonical ABI-encoded `(IntentOrder order, bytes32 r, bytes32 s, uint8 v)` (448 bytes).
    ///      Never reverts on malformed or dirty-padded signature payloads (assuming valid outer ABI calldata):
    ///      returns `0x1626ba7e` on success and `0xffffffff` on any context, policy, quarantine, epoch,
    ///      receiver, key-expiry, encoding, or signature failure.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (address(this) != SELF || pausedByQuarantine()) {
            return INVALID_SIGNATURE;
        }

        (bool decoded, IntentOrder memory order, bytes32 r, bytes32 s, uint8 v) = _decodeSignaturePayload(signature);
        if (!decoded) {
            return INVALID_SIGNATURE;
        }

        if (order.chainId != block.chainid) {
            return INVALID_SIGNATURE;
        }
        if (order.intentEpoch != currentIntentEpoch) {
            return INVALID_SIGNATURE;
        }
        if (block.timestamp > order.deadline) {
            return INVALID_SIGNATURE;
        }
        if (!allowedSettlements[order.settlementContract]) {
            return INVALID_SIGNATURE;
        }
        if (order.receiver == address(0) || (order.receiver != account && !allowedReceivers[order.receiver])) {
            return INVALID_SIGNATURE;
        }

        address key = order.sessionKey;
        if (key == address(0) || key == account || key == pqEscapeAuthority || revokedSessionKeys[key]) {
            return INVALID_SIGNATURE;
        }
        SessionKeyInfo memory keyInfo = sessionKeys[sessionKeyGeneration][key];
        if (!keyInfo.active || block.timestamp > keyInfo.validUntil || order.deadline > keyInfo.validUntil) {
            return INVALID_SIGNATURE;
        }

        if (!_checkBounds(order)) {
            return INVALID_SIGNATURE;
        }

        bytes32 expectedDigest = computeIntentDigest(order);
        if (hash != expectedDigest) {
            return INVALID_SIGNATURE;
        }

        if (uint256(r) == 0 || uint256(r) >= SECP256K1_N || uint256(s) == 0 || uint256(s) > SECP256K1_HALF_N) {
            return INVALID_SIGNATURE;
        }

        address recovered = ecrecover(expectedDigest, v, r, s);
        if (recovered == address(0) || recovered != key) {
            return INVALID_SIGNATURE;
        }

        return MAGIC_VALUE;
    }

    // -------------------------------------------------------------------------
    // Emergency PQ Kill-Switch & Quarantine Controls
    // -------------------------------------------------------------------------

    /// @notice 1-tx O(1) kill-switch invalidating all outstanding classical DEX intents and all active
    ///         session keys in O(1) by advancing both `currentIntentEpoch` and `sessionKeyGeneration`.
    /// @dev When invoked by `pqEscapeAuthority`, also latches `localQuarantinePaused = true` and
    ///      `pqQuarantineLocked = true` so classical `account` authority cannot unpause without PQ proof.
    function bumpIntentEpoch() external onlyAccountOrPqEscape returns (uint64 newEpoch) {
        newEpoch = ++currentIntentEpoch;
        uint64 newGeneration = ++sessionKeyGeneration;
        if (msg.sender == pqEscapeAuthority) {
            localQuarantinePaused = true;
            pqQuarantineLocked = true;
            emit LocalQuarantinePausedSet(true, true, msg.sender);
        }
        emit IntentEpochBumped(newEpoch, newGeneration, msg.sender);
    }

    /// @notice Direct PQ-authenticated 1-tx kill-switch via codehash-pinned ERC-7913 verifier.
    /// @dev Atomically increments `currentIntentEpoch`, increments `sessionKeyGeneration` (invalidating ALL
    ///      existing classical session keys in O(1) so compromised keys cannot re-sign under the new epoch),
    ///      and latches `localQuarantinePaused = true` with `pqQuarantineLocked = true`.
    function bumpIntentEpochWithPqProof(
        uint64 expectedEpoch,
        uint64 deadline,
        uint256 pqNonce,
        bytes calldata pqPublicKey,
        bytes calldata pqSignature
    ) external returns (uint64 newEpoch) {
        bytes32 digest = computePqBumpEpochDigest(expectedEpoch, deadline, pqNonce);
        _verifyAndConsumePqProof(expectedEpoch, deadline, pqNonce, digest, pqPublicKey, pqSignature);

        newEpoch = ++currentIntentEpoch;
        uint64 newGeneration = ++sessionKeyGeneration;
        localQuarantinePaused = true;
        pqQuarantineLocked = true;
        emit LocalQuarantinePausedSet(true, true, msg.sender);
        emit IntentEpochBumped(newEpoch, newGeneration, msg.sender);
    }

    /// @notice Clears `localQuarantinePaused` and `pqQuarantineLocked` using a fresh PQ proof.
    function unpauseWithPqProof(
        uint64 expectedEpoch,
        uint64 deadline,
        uint256 pqNonce,
        bytes calldata pqPublicKey,
        bytes calldata pqSignature
    ) external {
        bytes32 digest = computePqUnpauseDigest(expectedEpoch, deadline, pqNonce);
        _verifyAndConsumePqProof(expectedEpoch, deadline, pqNonce, digest, pqPublicKey, pqSignature);

        localQuarantinePaused = false;
        pqQuarantineLocked = false;
        emit LocalQuarantinePausedSet(false, false, msg.sender);
    }

    /// @notice Latches or clears local quarantine pause. PQ escape authority latches `pqQuarantineLocked = true`,
    ///         requiring `unpauseWithPqProof` to resume; routine `account` pause can be cleared by `account`.
    function setLocalQuarantinePaused(bool paused) external {
        if (address(this) != SELF) revert DelegatedCallForbidden();
        if (paused) {
            if (msg.sender != account && msg.sender != pqEscapeAuthority) {
                revert UnauthorizedCaller();
            }
            localQuarantinePaused = true;
            if (msg.sender == pqEscapeAuthority) {
                pqQuarantineLocked = true;
            }
            emit LocalQuarantinePausedSet(true, pqQuarantineLocked, msg.sender);
        } else {
            if (pqQuarantineLocked) revert PqQuarantineUnpauseRequired();
            if (msg.sender != account) {
                revert UnauthorizedCaller();
            }
            localQuarantinePaused = false;
            emit LocalQuarantinePausedSet(false, false, msg.sender);
        }
    }

    // -------------------------------------------------------------------------
    // Policy & Session-Key Administration (Account-Owned)
    // -------------------------------------------------------------------------

    /// @notice Registers a short-lived, bounded classical secp256k1 session key in the current generation.
    /// @dev Enforces non-reusable PQ root-key isolation, permanent revocation check, and bounded `validUntil`.
    function registerSessionKey(address sessionKey, bytes32 sessionKeyMaterialHash, uint64 validUntil)
        external
        onlyAccount
    {
        if (sessionKey == address(0)) revert ZeroAddress();
        if (sessionKeyMaterialHash == bytes32(0)) revert ZeroHash();
        if (
            sessionKey == account || sessionKey == pqEscapeAuthority || sessionKeyMaterialHash == pqRootKeyHash
                || keccak256(abi.encode(sessionKey)) == pqRootKeyHash
                || keccak256(abi.encodePacked(sessionKey)) == pqRootKeyHash
        ) {
            revert PqRootKeyReuseForbidden();
        }
        if (revokedSessionKeys[sessionKey]) {
            revert SessionKeyAlreadyRevoked(sessionKey);
        }
        uint64 maxDur = maxSessionDuration;
        if (validUntil <= block.timestamp || uint256(validUntil) > block.timestamp + uint256(maxDur)) {
            revert InvalidSessionExpiry(validUntil, block.timestamp, maxDur);
        }

        uint64 gen = sessionKeyGeneration;
        sessionKeys[gen][sessionKey] = SessionKeyInfo({active: true, validUntil: validUntil});
        emit SessionKeyRegistered(sessionKey, sessionKeyMaterialHash, gen, validUntil);
    }

    /// @notice Permanently revokes a classical session key (cannot be re-registered in any generation).
    function revokeSessionKey(address sessionKey) external onlyAccountOrPqEscape {
        if (sessionKey == address(0)) revert ZeroAddress();
        delete sessionKeys[sessionKeyGeneration][sessionKey];
        revokedSessionKeys[sessionKey] = true;
        emit SessionKeyRevoked(sessionKey, msg.sender);
    }

    function setSettlementAllowed(address settlement, bool allowed) external onlyAccount {
        if (allowed && settlement == address(0)) revert ZeroAddress();
        allowedSettlements[settlement] = allowed;
        emit SettlementAllowanceSet(settlement, allowed);
    }

    function setReceiverAllowed(address receiver, bool allowed) external onlyAccount {
        if (allowed && receiver == address(0)) revert ZeroAddress();
        allowedReceivers[receiver] = allowed;
        emit ReceiverAllowanceSet(receiver, allowed);
    }

    function setMaxSessionDuration(uint64 duration) external onlyAccount {
        if (duration == 0) revert InvalidSessionDuration();
        maxSessionDuration = duration;
        emit MaxSessionDurationSet(duration);
    }

    function setPairBound(address sellToken, address buyToken, PairBound calldata bound) external onlyAccount {
        if (bound.enabled) {
            if (sellToken == address(0) || buyToken == address(0)) revert ZeroAddress();
            if (sellToken == buyToken || bound.maxSellAmount == 0 || bound.minBuyAmount == 0) {
                revert InvalidPairBound();
            }
        }
        pairBounds[pairKey(sellToken, buyToken)] = bound;
        emit PairBoundSet(
            sellToken,
            buyToken,
            bound.enabled,
            bound.maxSellAmount,
            bound.minBuyAmount,
            bound.maxSessionExpiry,
            bound.minRateWad
        );
    }

    /// @notice Sets or clears (`0`) an optional global per-order sell ceiling for `sellToken` across all pairs.
    function setMaxSellPerToken(address sellToken, uint256 maxSellAmount) external onlyAccount {
        if (sellToken == address(0)) revert ZeroAddress();
        maxSellPerToken[sellToken] = maxSellAmount;
        emit MaxSellPerTokenSet(sellToken, maxSellAmount);
    }

    function setMigrationGuard(address guard) external onlyAccount {
        if (guard != address(0)) {
            _requireValidContract(guard);
        }
        migrationGuard = guard;
        emit MigrationGuardSet(guard);
    }

    function setAgentGuardHook(address hook) external onlyAccount {
        if (hook != address(0)) {
            _requireValidContract(hook);
            if (!_supportsErc165(hook, AGENT_GUARD_HOOK_INTERFACE_ID)) {
                revert UnsupportedInterface(hook, AGENT_GUARD_HOOK_INTERFACE_ID);
            }
        }
        agentGuardHook = hook;
        emit AgentGuardHookSet(hook);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _verifyAndConsumePqProof(
        uint64 expectedEpoch,
        uint64 deadline,
        uint256 pqNonce,
        bytes32 digest,
        bytes calldata pqPublicKey,
        bytes calldata pqSignature
    ) internal {
        if (address(this) != SELF) revert DelegatedCallForbidden();
        if (pqVerifier == address(0)) revert PqVerifierNotConfigured();
        if (!_hasValidContractCode(pqVerifier) || pqVerifier.codehash != pqVerifierCodehash) {
            revert PqVerifierCodehashMismatch();
        }
        if (expectedEpoch != currentIntentEpoch) {
            revert EpochMismatch(expectedEpoch, currentIntentEpoch);
        }
        if (block.timestamp > deadline) {
            revert AuthorizationExpired(deadline, block.timestamp);
        }
        if (usedPqNonces[pqNonce]) {
            revert PqNonceAlreadyUsed(pqNonce);
        }
        if (keccak256(pqPublicKey) != pqRootKeyHash) {
            revert InvalidPqRootKey();
        }

        (bool ok, bytes32 word) = _staticcallWord(
            pqVerifier, abi.encodeCall(IERC7913Verifier.verify, (pqPublicKey, digest, pqSignature)), gasleft()
        );
        if (!ok || word != bytes32(ERC7913_MAGIC)) {
            revert InvalidPqSignature();
        }

        usedPqNonces[pqNonce] = true;
    }

    function _buildDomainSeparator(uint256 chainId_) internal view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, chainId_, address(this)));
    }

    function _decodeSignaturePayload(bytes calldata signature)
        internal
        pure
        returns (bool ok, IntentOrder memory order, bytes32 r, bytes32 s, uint8 v)
    {
        if (signature.length != SIGNATURE_PAYLOAD_LENGTH) {
            return (false, order, bytes32(0), bytes32(0), 0);
        }

        uint256 w;
        order.chainId = uint256(bytes32(signature[0:32]));

        w = uint256(bytes32(signature[32:64]));
        if ((w >> 160) != 0) return (false, order, bytes32(0), bytes32(0), 0);
        order.settlementContract = address(uint160(w));

        w = uint256(bytes32(signature[64:96]));
        if ((w >> 160) != 0) return (false, order, bytes32(0), bytes32(0), 0);
        order.sellToken = address(uint160(w));

        w = uint256(bytes32(signature[96:128]));
        if ((w >> 160) != 0) return (false, order, bytes32(0), bytes32(0), 0);
        order.buyToken = address(uint160(w));

        w = uint256(bytes32(signature[128:160]));
        if ((w >> 160) != 0) return (false, order, bytes32(0), bytes32(0), 0);
        order.receiver = address(uint160(w));

        order.maxSellAmount = uint256(bytes32(signature[160:192]));
        order.minBuyAmount = uint256(bytes32(signature[192:224]));

        w = uint256(bytes32(signature[224:256]));
        if ((w >> 64) != 0) return (false, order, bytes32(0), bytes32(0), 0);
        order.deadline = uint64(w);

        w = uint256(bytes32(signature[256:288]));
        if ((w >> 64) != 0) return (false, order, bytes32(0), bytes32(0), 0);
        order.intentEpoch = uint64(w);

        order.nonce = uint256(bytes32(signature[288:320]));

        w = uint256(bytes32(signature[320:352]));
        if ((w >> 160) != 0) return (false, order, bytes32(0), bytes32(0), 0);
        order.sessionKey = address(uint160(w));

        r = bytes32(signature[352:384]);
        s = bytes32(signature[384:416]);

        w = uint256(bytes32(signature[416:448]));
        if (w != 27 && w != 28) return (false, order, bytes32(0), bytes32(0), 0);
        v = uint8(w);
        ok = true;
    }

    function _checkBounds(IntentOrder memory order) internal view returns (bool) {
        PairBound storage bound = pairBounds[pairKey(order.sellToken, order.buyToken)];
        if (!bound.enabled) {
            return false;
        }
        if (order.maxSellAmount == 0 || order.maxSellAmount > bound.maxSellAmount) {
            return false;
        }
        if (order.minBuyAmount < bound.minBuyAmount) {
            return false;
        }
        if (bound.maxSessionExpiry != 0 && order.deadline > bound.maxSessionExpiry) {
            return false;
        }
        if (bound.minRateWad != 0) {
            if (order.minBuyAmount > type(uint256).max / 1e18) {
                return false;
            }
            if ((order.minBuyAmount * 1e18) / order.maxSellAmount < bound.minRateWad) {
                return false;
            }
        }
        uint256 tokenCap = maxSellPerToken[order.sellToken];
        if (tokenCap != 0 && order.maxSellAmount > tokenCap) {
            return false;
        }
        return true;
    }

    function _requireValidContract(address target) internal view {
        if (target.code.length == 0) revert NotAContract(target);
        if (_hasEip7702Prefix(target)) revert Eip7702TargetForbidden(target);
    }

    function _hasValidContractCode(address target) internal view returns (bool) {
        return target.code.length != 0 && !_hasEip7702Prefix(target);
    }

    function _hasEip7702Prefix(address target) internal view returns (bool) {
        uint256 prefix;
        assembly ("memory-safe") {
            mstore(0, 0)
            extcodecopy(target, 0, 0, 2)
            prefix := shr(240, mload(0))
        }
        return prefix == EIP7702_PREFIX;
    }

    function _staticcallWord(address target, bytes memory payload, uint256 gasCap)
        internal
        view
        returns (bool ok, bytes32 word)
    {
        if (!_hasValidContractCode(target)) {
            return (false, bytes32(0));
        }
        assembly ("memory-safe") {
            mstore(0, 0)
            let callOk := staticcall(gasCap, target, add(payload, 32), mload(payload), 0, 32)
            if and(callOk, eq(returndatasize(), 32)) {
                ok := 1
                word := mload(0)
            }
        }
    }

    function _queryErc165(address target, bytes4 interfaceId) internal view returns (bool ok, bool supported) {
        (bool callOk, bytes32 word) =
            _staticcallWord(target, abi.encodeCall(IERC165.supportsInterface, (interfaceId)), GUARD_STATICCALL_GAS_CAP);
        if (!callOk || uint256(word) > 1) {
            return (false, false);
        }
        return (true, uint256(word) == 1);
    }

    function _supportsErc165(address target, bytes4 interfaceId) internal view returns (bool) {
        (bool ok165, bool sup165) = _queryErc165(target, type(IERC165).interfaceId);
        if (!ok165 || !sup165) {
            return false;
        }
        (bool okInv, bool supInv) = _queryErc165(target, INVALID_SIGNATURE);
        if (!okInv || supInv) {
            return false;
        }
        if (interfaceId == type(IERC165).interfaceId) {
            return true;
        }
        (bool okTarget, bool supTarget) = _queryErc165(target, interfaceId);
        return okTarget && supTarget;
    }
}
