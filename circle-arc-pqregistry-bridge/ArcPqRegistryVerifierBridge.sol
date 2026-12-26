// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title Minimal ERC-165 interface (0x01ffc9a7)
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @title Minimal ERC-7913 signature verifier interface (0x024ad318)
interface IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @title Pure SLH-DSA-SHA2-128s verification interface (`GlauxSlhVerifier`)
interface ISlhVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @title Arc native SLH-DSA-SHA2-128s precompile interface (`0x1800...0004`, selector `0xbf4db8ba`)
interface IArcSlhPrecompile {
    function verifySlhDsaSha2128s(bytes calldata vk, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @title ArcPqRegistryVerifierBridge
/// @notice Active post-quantum enrollment, cutoff lock, and dual-path SLH-DSA-SHA2-128s verifier bridge
///         closing the passive-log gap of Circle's `PQRegistry` across pure-EVM and Arc native precompile paths.
/// @dev Unaudited offline prototype for evaluation and testnets only; do not use with real funds.
///      Key invariants:
///      1. Mandatory Proof-of-Possession (PoP) over domain-bound `(chainId, address(this), account, pqPubKey32)`
///         before any 32-byte SLH-DSA-SHA2-128s public key (`PK.seed || PK.root`) is recorded.
///      2. Irrevocable post-cutoff lock (`lockClassicalOverwrite()` or crossing `effectiveCutoffBlock`):
///         disables classical ECDSA enrollment and overwrite permanently (including first-time enrollment once
///         `globalCutoffBlock` is reached); rotation requires an SLH-DSA signature from the currently enrolled
///         key over `(chainId, address(this), account, newPqPubKey32, rotationNonce)` plus fresh PoP from the
///         replacement key. Pre-cutoff classical key updates also increment `rotationNonce` so discarded
///         pre-signed rotations cannot be replayed if a prior key is re-enrolled.
///      3. Fail-closed dual-path verification with zero admin roles: `arcPrecompile` is strictly pinned to
///         `address(0)` (disabled) or canonical `ARC_SLH_PRECOMPILE` (`0x1800...0004`). `arcPrecompileEnabled`
///         ALWAYS starts `false` at deployment and upgrades permissionlessly via `activateArcPrecompile` only
///         after a four-vector cryptographic probe (positive + flipped digest + flipped pubkey + flipped
///         signature byte) verified against codehash-pinned `GlauxSlhVerifier` (`2,058 B`).
///         Every verifier call enforces 32-byte bounded `STATICCALL`, exact `returndatasize() == 32`, exact
///         `uint256(1)` return value, and rejection of EIP-7702 (`0xef01`) delegated targets.
///      4. Implements ERC-7913 (`0x024ad318` / `0xffffffff`), ERC-165 (`0x01ffc9a7`), and `SELF` `DELEGATECALL`
///         context isolation across all state-mutating and state-reading entry points.
contract ArcPqRegistryVerifierBridge is IERC165, IERC7913SignatureVerifier {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------

    /// @notice Canonical Arc native SLH-DSA-SHA2-128s precompile address (target activation 2027-03-31).
    address public constant ARC_SLH_PRECOMPILE = 0x1800000000000000000000000000000000000004;

    /// @notice ERC-7913 valid-signature magic value (`bytes4(keccak256("verify(bytes,bytes32,bytes)"))`).
    bytes4 public constant ERC7913_MAGIC = 0x024ad318;

    /// @notice ERC-7913 invalid-signature sentinel.
    bytes4 public constant ERC7913_INVALID = 0xffffffff;

    /// @notice FIPS 205 SLH-DSA-SHA2-128s public key size in bytes (`PK.seed || PK.root`).
    uint256 public constant SLH_PK_BYTES = 32;

    /// @notice FIPS 205 SLH-DSA-SHA2-128s signature size in bytes.
    uint256 public constant SLH_SIG_BYTES = 7856;

    /// @notice Low-address boundary rejected for account callers (matches Circle `PQRegistry` precompile guard).
    uint160 public constant MIN_ACCOUNT_ADDRESS = 0xFFFF;

    /// @dev EIP-7702 delegation designator 2-byte prefix (`0xef01`), forbidden on verifier targets.
    uint256 private constant EIP7702_PREFIX = 0xef01;

    /// @notice Domain separation tag for Proof-of-Possession enrollment digests.
    string public constant POP_DOMAIN_TAG = "GLAUX_ARC_POP_V1";

    /// @notice Domain separation tag for PQ-authenticated key rotation digests.
    string public constant ROTATE_DOMAIN_TAG = "GLAUX_ARC_ROTATE_V1";

    // -------------------------------------------------------------------------
    // Types
    // -------------------------------------------------------------------------

    struct AccountPqState {
        bytes32 pqPubKey32;
        uint64 enrolledBlock;
        uint64 cutoffBlock;
        uint64 rotationNonce;
        bool classicalLocked;
    }

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error DelegatedCallForbidden();
    error InvalidSender();
    error InvalidSlhVerifier();
    error InvalidArcPrecompile();
    error InvalidPrecompileGasCap();
    error Eip7702TargetForbidden(address target);
    error InvalidPqPublicKey();
    error SamePqPublicKey();
    error AccountNotEnrolled();
    error ClassicalOverwriteLocked();
    error InvalidCutoffBlock();
    error InvalidPopSignature();
    error InvalidRotationSignature();
    error ArcPrecompileAlreadyEnabled();
    error InvalidProbeSignature();
    error ArcPrecompileProbeFailed();

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event PqKeyEnrolled(
        address indexed account, bytes32 indexed pqPubKey32, uint64 enrolledBlock, bool isUpdate, uint64 rotationNonce
    );
    event ClassicalOverwritePermanentlyLocked(address indexed account, uint64 lockedBlock);
    event AccountCutoffBlockSet(address indexed account, uint64 cutoffBlock);
    event PqKeyRotated(
        address indexed account,
        bytes32 indexed previousPqPubKey32,
        bytes32 indexed newPqPubKey32,
        uint64 rotationNonce,
        uint64 rotatedBlock
    );
    event ArcPrecompileActivated(address indexed precompile, address indexed caller);

    // -------------------------------------------------------------------------
    // Immutables
    // -------------------------------------------------------------------------

    address private immutable SELF;

    /// @notice Pure-EVM `GlauxSlhVerifier` deployment address (`2,058 B`, stateless).
    address public immutable slhVerifier;

    /// @notice Pinned runtime codehash of `slhVerifier` captured at deployment.
    bytes32 public immutable slhVerifierCodehash;

    /// @notice Target Arc native SLH-DSA precompile address (`address(0)` or `ARC_SLH_PRECOMPILE`).
    address public immutable arcPrecompile;

    /// @notice Gas ceiling forwarded to each Arc native precompile `STATICCALL`.
    uint256 public immutable precompileGasCap;

    /// @notice Optional global block height after which classical ECDSA enrollment/overwrites are locked (`0` = disabled).
    /// @dev On Arbitrum / Arb-stack chains `block.number` reflects L1 height rather than L2 sequencer height.
    uint64 public immutable globalCutoffBlock;

    // -------------------------------------------------------------------------
    // Storage (Zero Admin / Zero Governance Keys)
    // -------------------------------------------------------------------------

    /// @notice Explicit activation flag routing verification to `arcPrecompile` when `true`.
    /// @dev Always initialized to `false` at construction; can only be latched `true` via `activateArcPrecompile`.
    bool public arcPrecompileEnabled;

    mapping(address => AccountPqState) private _accounts;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier noDelegateCall() {
        if (address(this) != SELF) revert DelegatedCallForbidden();
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /// @param _slhVerifier Deployed pure-EVM `GlauxSlhVerifier` contract (must have non-empty non-7702 code).
    /// @param _arcPrecompile `ARC_SLH_PRECOMPILE` (`0x1800...0004`), or `address(0)` on non-Arc chains.
    /// @param _precompileGasCap Non-zero gas limit forwarded to Arc native precompile calls.
    /// @param _globalCutoffBlock Optional global cutoff block (`0` for per-account / manual lock only).
    constructor(address _slhVerifier, address _arcPrecompile, uint256 _precompileGasCap, uint64 _globalCutoffBlock) {
        if (_slhVerifier == address(0) || _slhVerifier.code.length == 0) {
            revert InvalidSlhVerifier();
        }
        if (_isEip7702Delegated(_slhVerifier)) revert Eip7702TargetForbidden(_slhVerifier);
        if (_precompileGasCap == 0) revert InvalidPrecompileGasCap();
        if (_arcPrecompile != address(0) && _arcPrecompile != ARC_SLH_PRECOMPILE) {
            revert InvalidArcPrecompile();
        }
        if (_arcPrecompile != address(0) && _isEip7702Delegated(_arcPrecompile)) {
            revert Eip7702TargetForbidden(_arcPrecompile);
        }

        SELF = address(this);
        slhVerifier = _slhVerifier;
        slhVerifierCodehash = _slhVerifier.codehash;
        arcPrecompile = _arcPrecompile;
        precompileGasCap = _precompileGasCap;
        globalCutoffBlock = _globalCutoffBlock;
    }

    // -------------------------------------------------------------------------
    // Enrollment, Cutoff Lock & PQ-Signed Rotation
    // -------------------------------------------------------------------------

    /// @notice Enrolls or updates `msg.sender`'s active 32-byte SLH-DSA-SHA2-128s public key after verifying PoP.
    /// @dev Rejects low/precompile senders (`<= 0xFFFF`), zero keys, re-enrolling `msg.sender`'s own currently
    ///      active key, post-cutoff or locked accounts (including first-time enrollment after `globalCutoffBlock`),
    ///      and invalid PoP. Pre-cutoff updates increment `rotationNonce` to invalidate stale rotations.
    /// @param pqPubKey32 Raw 32-byte FIPS 205 public key (`PK.seed || PK.root`).
    /// @param popSignature 7,856-byte SLH-DSA-SHA2-128s pure-mode signature over `computePopDigest(msg.sender, pqPubKey32)`.
    function enrollVerifiedPqKey(bytes32 pqPubKey32, bytes calldata popSignature) external noDelegateCall {
        if (uint160(msg.sender) <= MIN_ACCOUNT_ADDRESS) revert InvalidSender();
        if (pqPubKey32 == bytes32(0)) revert InvalidPqPublicKey();
        if (_isClassicalOverwriteLocked(msg.sender)) revert ClassicalOverwriteLocked();

        AccountPqState storage st = _accounts[msg.sender];
        bytes32 previousKey = st.pqPubKey32;
        if (pqPubKey32 == previousKey) revert SamePqPublicKey();

        bytes32 popDigest = _computePopDigest(msg.sender, pqPubKey32);
        if (!_verifyDualPath(pqPubKey32, popDigest, popSignature)) revert InvalidPopSignature();

        bool isUpdate = previousKey != bytes32(0);
        uint64 nextNonce = st.rotationNonce;
        if (isUpdate) {
            nextNonce += 1;
            st.rotationNonce = nextNonce;
        }
        st.pqPubKey32 = pqPubKey32;
        st.enrolledBlock = uint64(block.number);

        emit PqKeyEnrolled(msg.sender, pqPubKey32, uint64(block.number), isUpdate, nextNonce);
    }

    /// @notice Irrevocably disables classical ECDSA overwrites for `msg.sender`.
    /// @dev Requires an already-enrolled PQ key so an account cannot brick itself before enrollment.
    function lockClassicalOverwrite() external noDelegateCall {
        if (uint160(msg.sender) <= MIN_ACCOUNT_ADDRESS) revert InvalidSender();
        AccountPqState storage st = _accounts[msg.sender];
        if (st.pqPubKey32 == bytes32(0)) revert AccountNotEnrolled();

        if (!st.classicalLocked) {
            st.classicalLocked = true;
            emit ClassicalOverwritePermanentlyLocked(msg.sender, uint64(block.number));
        }
    }

    /// @notice Configures or monotonically tightens `msg.sender`'s personal classical-overwrite cutoff block.
    /// @dev Cannot be postponed above `effectiveCutoffBlock`, and cannot be changed once classical overwrite is locked.
    ///      Note: on Arbitrum / Arb-stack chains `block.number` reflects L1 block height; use L1 block height or
    ///      `lockClassicalOverwrite()` for immediate chain-agnostic locking.
    /// @param cutoffBlock Non-zero block number at which classical overwrites become permanently disabled.
    function setAccountCutoffBlock(uint64 cutoffBlock) external noDelegateCall {
        if (uint160(msg.sender) <= MIN_ACCOUNT_ADDRESS) revert InvalidSender();
        AccountPqState storage st = _accounts[msg.sender];
        if (st.pqPubKey32 == bytes32(0)) revert AccountNotEnrolled();
        if (_isClassicalOverwriteLocked(msg.sender)) revert ClassicalOverwriteLocked();
        if (cutoffBlock == 0) revert InvalidCutoffBlock();
        uint64 currentEffective = _effectiveCutoffBlock(msg.sender);
        if (currentEffective != 0 && cutoffBlock >= currentEffective) revert InvalidCutoffBlock();

        st.cutoffBlock = cutoffBlock;
        emit AccountCutoffBlockSet(msg.sender, cutoffBlock);
    }

    /// @notice Rotates an enrolled account's PQ key using an SLH-DSA signature from the current key plus fresh PoP.
    /// @dev Permissionless submission: any relayer may submit valid post-quantum signatures even after cutoff/lock.
    /// @param account Account whose enrolled PQ key is being rotated.
    /// @param newPqPubKey32 Replacement 32-byte SLH-DSA-SHA2-128s public key.
    /// @param currentKeySignature 7,856-byte signature from the enrolled key over `computeRotationDigest(...)`.
    /// @param newKeyPopSignature 7,856-byte PoP signature from `newPqPubKey32` over `computePopDigest(account, newPqPubKey32)`.
    function rotatePqKey(
        address account,
        bytes32 newPqPubKey32,
        bytes calldata currentKeySignature,
        bytes calldata newKeyPopSignature
    ) external noDelegateCall {
        if (uint160(account) <= MIN_ACCOUNT_ADDRESS) {
            revert InvalidSender();
        }
        if (newPqPubKey32 == bytes32(0)) revert InvalidPqPublicKey();

        AccountPqState storage st = _accounts[account];
        bytes32 currentKey = st.pqPubKey32;
        if (currentKey == bytes32(0)) revert AccountNotEnrolled();
        if (newPqPubKey32 == currentKey) revert SamePqPublicKey();

        uint64 nonce = st.rotationNonce;
        bytes32 rotateDigest = _computeRotationDigest(account, newPqPubKey32, nonce);
        if (!_verifyDualPath(currentKey, rotateDigest, currentKeySignature)) {
            revert InvalidRotationSignature();
        }

        bytes32 newPopDigest = _computePopDigest(account, newPqPubKey32);
        if (!_verifyDualPath(newPqPubKey32, newPopDigest, newKeyPopSignature)) {
            revert InvalidPopSignature();
        }

        st.rotationNonce = nonce + 1;
        st.pqPubKey32 = newPqPubKey32;
        st.enrolledBlock = uint64(block.number);

        emit PqKeyRotated(account, currentKey, newPqPubKey32, nonce, uint64(block.number));
    }

    // -------------------------------------------------------------------------
    // Adminless Cryptographic Precompile Activation
    // -------------------------------------------------------------------------

    /// @notice Permissionlessly activates `arcPrecompileEnabled` once `ARC_SLH_PRECOMPILE` passes a four-vector
    ///         cryptographic probe cross-checked against codehash-pinned pure-EVM `GlauxSlhVerifier`.
    /// @dev Zero admin keys: cannot be triggered before `0x1800...0004` is live because an empty precompile
    ///      (`returndatasize() == 0`), an always-false target, an always-true target, a reverting target, or
    ///      a stub ignoring digest, public key, or signature all fail the positive + 3 bit-flipped negative probes.
    /// @param probePubKey32 Valid 32-byte SLH-DSA-SHA2-128s public key for the probe vector.
    /// @param probeDigest 32-byte message digest signed by `probeSignature`.
    /// @param probeSignature Valid 7,856-byte pure-mode SLH-DSA-SHA2-128s signature over `probeDigest`.
    function activateArcPrecompile(bytes32 probePubKey32, bytes32 probeDigest, bytes calldata probeSignature)
        external
        noDelegateCall
    {
        if (arcPrecompileEnabled) revert ArcPrecompileAlreadyEnabled();
        address precompile = arcPrecompile;
        if (precompile != ARC_SLH_PRECOMPILE) revert InvalidArcPrecompile();
        if (_isEip7702Delegated(precompile)) revert Eip7702TargetForbidden(precompile);
        if (probePubKey32 == bytes32(0)) revert InvalidPqPublicKey();
        if (probeSignature.length != SLH_SIG_BYTES) revert InvalidProbeSignature();

        if (!_verifyPureEvm(probePubKey32, probeDigest, probeSignature)) {
            revert InvalidProbeSignature();
        }

        bytes memory sigBuf = probeSignature;

        // 1. Positive probe: valid (pk, digest, sig) MUST return canonical true (uint256(1)).
        _requireArcProbe(precompile, probePubKey32, probeDigest, sigBuf, true);

        // 2. Negative probe (flipped digest): MUST return canonical false (uint256(0)).
        _requireArcProbe(precompile, probePubKey32, probeDigest ^ bytes32(uint256(1)), sigBuf, false);

        // 3. Negative probe (flipped public key): MUST return canonical false (uint256(0)).
        _requireArcProbe(precompile, probePubKey32 ^ bytes32(uint256(1)), probeDigest, sigBuf, false);

        // 4. Negative probe (flipped signature byte): MUST return canonical false (uint256(0)).
        sigBuf[0] = bytes1(uint8(sigBuf[0]) ^ 0x01);
        _requireArcProbe(precompile, probePubKey32, probeDigest, sigBuf, false);

        arcPrecompileEnabled = true;
        emit ArcPrecompileActivated(precompile, msg.sender);
    }

    function _requireArcProbe(address precompile, bytes32 pk, bytes32 digest, bytes memory sig, bool expectedValid)
        private
        view
    {
        bytes memory callData = abi.encodeCall(
            IArcSlhPrecompile.verifySlhDsaSha2128s, (abi.encodePacked(pk), abi.encodePacked(digest), sig)
        );
        (bool answered, bool valid) = _staticCallCanonicalBool32(precompile, precompileGasCap, callData);
        if (!answered || valid != expectedValid) revert ArcPrecompileProbeFailed();
    }

    // -------------------------------------------------------------------------
    // Fail-Closed Dual-Path Verification & ERC-7913 / ERC-165
    // -------------------------------------------------------------------------

    /// @notice Verifies a 7,856-byte SLH-DSA-SHA2-128s signature over a 32-byte digest via the active path.
    /// @dev Fails closed (`false`) on `DELEGATECALL`, malformed lengths, empty/malformed precompile returns,
    ///      or EIP-7702 delegated / codehash-mismatched verifier targets.
    function verifySignature(bytes32 pqPubKey32, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (address(this) != SELF) return false;
        if (pqPubKey32 == bytes32(0) || signature.length != SLH_SIG_BYTES) return false;
        return _verifyDualPath(pqPubKey32, digest, signature);
    }

    /// @notice Verifies an SLH-DSA-SHA2-128s signature against the enrolled active PQ key of `account`.
    function verifyAccountSignature(address account, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (address(this) != SELF) return false;
        bytes32 enrolledKey = _accounts[account].pqPubKey32;
        if (enrolledKey == bytes32(0) || signature.length != SLH_SIG_BYTES) return false;
        return _verifyDualPath(enrolledKey, digest, signature);
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @dev Non-reverting: invalid key lengths (`!= 32`), zero keys, invalid signature lengths (`!= 7856`),
    ///      `DELEGATECALL` contexts, and failed verifier calls all return `0xffffffff`.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        if (address(this) != SELF) return ERC7913_INVALID;
        if (key.length != SLH_PK_BYTES || signature.length != SLH_SIG_BYTES) {
            return ERC7913_INVALID;
        }

        bytes32 pqPubKey32;
        assembly ("memory-safe") {
            pqPubKey32 := calldataload(key.offset)
        }
        if (pqPubKey32 == bytes32(0)) return ERC7913_INVALID;

        return _verifyDualPath(pqPubKey32, hash, signature) ? ERC7913_MAGIC : ERC7913_INVALID;
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IERC7913SignatureVerifier).interfaceId;
    }

    // -------------------------------------------------------------------------
    // Digest & State Views
    // -------------------------------------------------------------------------

    /// @notice Computes the domain-bound Proof-of-Possession digest for `account` and `pqPubKey32`.
    function computePopDigest(address account, bytes32 pqPubKey32) public view noDelegateCall returns (bytes32) {
        return _computePopDigest(account, pqPubKey32);
    }

    /// @notice Computes the domain-bound PQ-signed key rotation digest for `account`, `newPqPubKey32`, and `rotationNonce`.
    function computeRotationDigest(address account, bytes32 newPqPubKey32, uint64 rotationNonce)
        public
        view
        noDelegateCall
        returns (bytes32)
    {
        return _computeRotationDigest(account, newPqPubKey32, rotationNonce);
    }

    /// @notice Returns the effective classical-overwrite cutoff block for `account` (`0` if none configured).
    function effectiveCutoffBlock(address account) public view noDelegateCall returns (uint64) {
        return _effectiveCutoffBlock(account);
    }

    /// @notice Returns true once classical ECDSA overwrite is permanently disabled for `account`.
    function isClassicalOverwriteLocked(address account) public view noDelegateCall returns (bool) {
        return _isClassicalOverwriteLocked(account);
    }

    /// @notice Returns the full enrolled PQ state for `account`.
    function getAccountPqState(address account) external view noDelegateCall returns (AccountPqState memory) {
        return _accounts[account];
    }

    // -------------------------------------------------------------------------
    // Internal Helpers & Fail-Closed Verification Primitives
    // -------------------------------------------------------------------------

    function _computePopDigest(address account, bytes32 pqPubKey32) private view returns (bytes32) {
        return keccak256(abi.encode(POP_DOMAIN_TAG, block.chainid, address(this), account, pqPubKey32));
    }

    function _computeRotationDigest(address account, bytes32 newPqPubKey32, uint64 rotationNonce)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(ROTATE_DOMAIN_TAG, block.chainid, address(this), account, newPqPubKey32, rotationNonce)
        );
    }

    function _effectiveCutoffBlock(address account) private view returns (uint64) {
        uint64 acctCutoff = _accounts[account].cutoffBlock;
        uint64 globCutoff = globalCutoffBlock;
        if (acctCutoff == 0) return globCutoff;
        if (globCutoff == 0) return acctCutoff;
        return acctCutoff < globCutoff ? acctCutoff : globCutoff;
    }

    function _isClassicalOverwriteLocked(address account) private view returns (bool) {
        AccountPqState storage st = _accounts[account];
        if (st.classicalLocked) return true;
        uint64 cutoff = _effectiveCutoffBlock(account);
        return cutoff != 0 && block.number >= cutoff;
    }

    function _verifyDualPath(bytes32 pqPubKey32, bytes32 digest, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        if (pqPubKey32 == bytes32(0) || signature.length != SLH_SIG_BYTES) return false;

        if (arcPrecompileEnabled) {
            address precompile = arcPrecompile;
            if (precompile != ARC_SLH_PRECOMPILE || _isEip7702Delegated(precompile)) return false;

            bytes memory precompileCall = abi.encodeCall(
                IArcSlhPrecompile.verifySlhDsaSha2128s,
                (abi.encodePacked(pqPubKey32), abi.encodePacked(digest), signature)
            );
            return _staticCallBool32(precompile, precompileGasCap, precompileCall);
        }

        return _verifyPureEvm(pqPubKey32, digest, signature);
    }

    function _verifyPureEvm(bytes32 pqPubKey32, bytes32 digest, bytes calldata signature) private view returns (bool) {
        address verifier = slhVerifier;
        if (verifier.code.length == 0) return false;
        if (_isEip7702Delegated(verifier)) return false;
        if (verifier.codehash != slhVerifierCodehash) return false;

        bytes memory pureCall = abi.encodeCall(
            ISlhVerifier.verifyPure, (abi.encodePacked(pqPubKey32), "", abi.encodePacked(digest), signature)
        );
        return _staticCallBool32(verifier, gasleft(), pureCall);
    }

    /// @dev Returnbomb-proof `STATICCALL`: caps copied output at 32 bytes, requires exact `returndatasize() == 32`,
    ///      and accepts ONLY exact `uint256(1)`. Any revert, empty return, oversized return, or dirty word fails closed.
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

    /// @dev Returnbomb-proof `STATICCALL` returning `(answered, valid)` for multi-vector precompile probing:
    ///      `answered` requires `ok == 1`, `returndatasize() == 32`, and `word < 2` (`0` or `1`).
    function _staticCallCanonicalBool32(address target, uint256 gasLimit, bytes memory callData)
        private
        view
        returns (bool answered, bool valid)
    {
        assembly ("memory-safe") {
            mstore(0x00, 0)
            let ok := staticcall(gasLimit, target, add(callData, 0x20), mload(callData), 0x00, 0x20)
            let word := mload(0x00)
            answered := and(and(ok, eq(returndatasize(), 0x20)), lt(word, 2))
            valid := and(answered, eq(word, 1))
        }
    }

    /// @dev Returns true when `target` begins with the 2-byte EIP-7702 delegation prefix (`0xef01`).
    function _isEip7702Delegated(address target) private view returns (bool delegated) {
        assembly ("memory-safe") {
            let size := extcodesize(target)
            if iszero(lt(size, 2)) {
                mstore(0x00, 0)
                extcodecopy(target, 0x00, 0, 2)
                delegated := eq(shr(240, mload(0x00)), EIP7702_PREFIX)
            }
        }
    }
}
