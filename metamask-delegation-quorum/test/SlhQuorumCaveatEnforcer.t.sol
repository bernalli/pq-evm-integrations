// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhQuorumCaveatEnforcer} from "../src/SlhQuorumCaveatEnforcer.sol";
import {ICaveatEnforcer, ModeCode} from "../src/interfaces/ICaveatEnforcer.sol";
import {IERC165, IQuorumVerifier} from "../src/interfaces/IQuorumVerifier.sol";
import {DirectSlhQuorumErc8569Verifier} from "../src/vendor/DirectSlhQuorumErc8569Verifier.sol";
import {GlauxSlhVerifier} from "../src/vendor/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "../src/vendor/ISlhDsaVerifier.sol";

interface Vm {
    function chainId(uint256 id) external;
    function etch(address account, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function parseJsonAddress(string calldata json, string calldata key) external pure returns (address);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function prank(address sender) external;
    function readFile(string calldata path) external view returns (string memory);
    function setNonce(address account, uint64 newNonce) external;
}

contract NonErc8569Contract {
    function supportsInterface(bytes4) external pure returns (bool) {
        return false;
    }
}

/// @title MetaMask Delegation Framework PQ Quorum Caveat Enforcer Tests
/// @notice Verifies real FIPS 205 SLH-DSA-SHA2-128s 2-of-3 quorum proofs through
///         SlhQuorumCaveatEnforcer -> ERC-8569 DirectSlhQuorumErc8569Verifier -> GlauxSlhVerifier.
contract SlhQuorumCaveatEnforcerTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string private constant FIXTURE = "test/fixtures/quorum-2of3-fips205.json";
    ModeCode private constant MODE_SINGLE = ModeCode.wrap(bytes32(0));
    ModeCode private constant MODE_SINGLE_TRY = ModeCode.wrap(bytes32(uint256(0x01) << 240));
    ModeCode private constant MODE_BATCH = ModeCode.wrap(bytes32(uint256(0x01) << 248));

    SlhQuorumCaveatEnforcer private enforcer;
    DirectSlhQuorumErc8569Verifier private quorumVerifier;
    GlauxSlhVerifier private slhVerifier;

    address private deployer;
    address private delegationManager;
    address private delegator;
    address private redeemer;
    address private target;
    uint256 private value;
    bytes private callData;
    bytes32 private delegationHash;
    bytes32 private rosterRoot;
    uint256 private policy;
    bytes32 private expectedActionHash;
    bytes32 private expectedActionDigest;
    bytes private validProof;

    event log_named_uint(string name, uint256 value);

    function setUp() public {
        string memory fixture = vm.readFile(FIXTURE);
        vm.chainId(vm.parseJsonUint(fixture, ".chainId"));
        deployer = vm.parseJsonAddress(fixture, ".deployer");
        delegationManager = vm.parseJsonAddress(fixture, ".delegationManager");
        delegator = vm.parseJsonAddress(fixture, ".delegator");
        redeemer = vm.parseJsonAddress(fixture, ".redeemer");
        target = vm.parseJsonAddress(fixture, ".target");
        value = vm.parseJsonUint(fixture, ".value");
        callData = vm.parseJsonBytes(fixture, ".callData");
        delegationHash = vm.parseJsonBytes32(fixture, ".delegationHash");
        rosterRoot = vm.parseJsonBytes32(fixture, ".rosterRoot");
        policy = uint256(vm.parseJsonBytes32(fixture, ".policy"));
        expectedActionHash = vm.parseJsonBytes32(fixture, ".actionHash");
        expectedActionDigest = vm.parseJsonBytes32(fixture, ".actionDigest");
        validProof = vm.parseJsonBytes(fixture, ".proof");

        slhVerifier = new GlauxSlhVerifier();
        quorumVerifier = new DirectSlhQuorumErc8569Verifier(ISlhDsaVerifier(address(slhVerifier)));

        vm.setNonce(deployer, 0);
        vm.prank(deployer);
        enforcer = new SlhQuorumCaveatEnforcer(delegationManager, address(quorumVerifier));
        require(address(enforcer) == vm.parseJsonAddress(fixture, ".enforcer"), "deterministic enforcer address");
    }

    // ------------------------------------------------------------------ interface & positive tests

    function test_interfaceAndDomainBinding() public {
        require(IQuorumVerifier.verifyQuorum.selector == bytes4(0xcf61b5e4), "ERC-8569 selector");
        require(type(IQuorumVerifier).interfaceId == bytes4(0xcf61b5e4), "ERC-8569 interfaceId");
        require(quorumVerifier.supportsInterface(0xcf61b5e4), "supports IQuorumVerifier");
        require(quorumVerifier.supportsInterface(type(IERC165).interfaceId), "supports IERC165");

        bytes32 actionHash = enforcer.computeActionHash(delegationHash, target, value, callData);
        require(actionHash == expectedActionHash, "actionHash mismatch");

        bytes32 actionDigest = enforcer.computeActionDigest(rosterRoot, policy, delegationHash, target, value, callData);
        require(actionDigest == expectedActionDigest, "actionDigest mismatch");

        // All companion ICaveatEnforcer lifecycle hooks are callable no-ops.
        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);
        enforcer.beforeAllHook(terms, "", MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        enforcer.afterHook(terms, "", MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        enforcer.afterAllHook(terms, "", MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);

        emit log_named_uint("SlhQuorumCaveatEnforcer runtime bytes", address(enforcer).code.length);
        emit log_named_uint("DirectSlhQuorumErc8569Verifier runtime bytes", address(quorumVerifier).code.length);
    }

    /// @notice Positive end-to-end test: real 2-of-3 FIPS 205 SLH-DSA-SHA2-128s quorum proof
    ///         authorizes MetaMask delegation execution on beforeHook and marks nullifier.
    function test_positive_realFips205Quorum2of3Enforced() public {
        require(!enforcer.usedDigests(expectedActionDigest), "nullifier initially clear");

        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);

        vm.prank(delegationManager);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        (, uint64 beforeHookGas,,,) = vm.lastCallGas();

        require(enforcer.usedDigests(expectedActionDigest), "nullifier not marked");
        emit log_named_uint("beforeHook 2-of-3 FIPS 205 SLH-DSA execution gas", beforeHookGas);
    }

    // ------------------------------------------------------------------ explicit negative tests

    /// @notice 1-bit flip in proof header, Merkle sibling, signer 0 signature, or signer 2 signature
    ///         MUST revert with InvalidQuorumProof and leave nullifier unmarked.
    function test_negative_tamperedProofBitflip() public {
        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);

        // Header actionHash byte, signer 0 Merkle sibling, signer 0 sig byte, signer 2 last sig byte.
        uint256[4] memory offsets = [uint256(0), uint256(65), uint256(289), validProof.length - 1];
        for (uint256 i = 0; i < offsets.length; ++i) {
            bytes memory tampered = _copy(validProof);
            tampered[offsets[i]] ^= 0x01;

            vm.prank(delegationManager);
            vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumProof.selector);
            enforcer.beforeHook(terms, tampered, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        }
        require(!enforcer.usedDigests(expectedActionDigest), "nullifier mutated on tampered proof");
    }

    /// @notice Wrong delegationHash MUST revert with InvalidQuorumProof and leave nullifier unmarked.
    function test_negative_wrongDelegationHash() public {
        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);
        bytes32 wrongDelegationHash = bytes32(uint256(delegationHash) ^ 1);

        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumProof.selector);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, wrongDelegationHash, delegator, redeemer);

        require(!enforcer.usedDigests(expectedActionDigest), "nullifier mutated on wrong delegationHash");
    }

    /// @notice Mutating target, value, or callData in ERC-7579 execution calldata MUST revert.
    function test_negative_wrongExecutionPayload() public {
        bytes memory terms = _terms(rosterRoot, policy);

        // Wrong target
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumProof.selector);
        enforcer.beforeHook(
            terms,
            validProof,
            MODE_SINGLE,
            _execCalldata(address(uint160(target) ^ 1), value, callData),
            delegationHash,
            delegator,
            redeemer
        );

        // Wrong value
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumProof.selector);
        enforcer.beforeHook(
            terms,
            validProof,
            MODE_SINGLE,
            _execCalldata(target, value + 1, callData),
            delegationHash,
            delegator,
            redeemer
        );

        // Wrong callData
        bytes memory badCallData = _copy(callData);
        badCallData[badCallData.length - 1] ^= 0x01;
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumProof.selector);
        enforcer.beforeHook(
            terms,
            validProof,
            MODE_SINGLE,
            _execCalldata(target, value, badCallData),
            delegationHash,
            delegator,
            redeemer
        );
    }

    /// @notice Replaying an already-consumed quorum proof MUST revert with QuorumProofAlreadyUsed.
    function test_negative_replayOfUsedQuorumProof() public {
        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);

        vm.prank(delegationManager);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        require(enforcer.usedDigests(expectedActionDigest), "first call must consume nullifier");

        vm.prank(delegationManager);
        vm.expectRevert(
            abi.encodeWithSelector(SlhQuorumCaveatEnforcer.QuorumProofAlreadyUsed.selector, expectedActionDigest)
        );
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
    }

    /// @notice Unauthorized caller MUST revert without griefing the nullifier; wrong rosterRoot MUST revert.
    function test_negative_unauthorizedCallerAndWrongRosterRoot() public {
        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);

        // 1. Unauthorized caller (redeemer) reverts with UnauthorizedCaller and does NOT burn nullifier.
        vm.prank(redeemer);
        vm.expectRevert(SlhQuorumCaveatEnforcer.UnauthorizedCaller.selector);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        require(!enforcer.usedDigests(expectedActionDigest), "unauthorized caller burned nullifier");

        // 2. Wrong rosterRoot in _terms reverts with InvalidQuorumProof.
        bytes32 wrongRosterRoot = bytes32(uint256(rosterRoot) ^ 1);
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumProof.selector);
        enforcer.beforeHook(
            _terms(wrongRosterRoot, policy), validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer
        );

        // 3. After rejected unauthorized & wrong-roster calls, the legitimate manager call still succeeds.
        vm.prank(delegationManager);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        require(enforcer.usedDigests(expectedActionDigest), "legitimate call failed after rejected probes");
    }

    /// @notice EXECTYPE_TRY (0x0001...) and any non-zero ModeCode MUST revert without burning nullifier.
    function test_negative_execTypeTryRejected() public {
        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);

        // CALLTYPE_SINGLE | EXECTYPE_TRY (byte 0 = 0x00, byte 1 = 0x01) must be rejected so target
        // reverts cannot be swallowed and silently burn usedDigests[actionDigest].
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.UnsupportedExecutionMode.selector);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE_TRY, execCalldata, delegationHash, delegator, redeemer);
        require(!enforcer.usedDigests(expectedActionDigest), "EXECTYPE_TRY burned nullifier");

        // Non-zero mode selector / payload bytes must also be rejected.
        ModeCode nonZeroPayloadMode = ModeCode.wrap(bytes32(uint256(1)));
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.UnsupportedExecutionMode.selector);
        enforcer.beforeHook(terms, validProof, nonZeroPayloadMode, execCalldata, delegationHash, delegator, redeemer);
        require(!enforcer.usedDigests(expectedActionDigest), "non-zero mode payload burned nullifier");

        // Subsequent canonical single-default call still succeeds cleanly.
        vm.prank(delegationManager);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        require(enforcer.usedDigests(expectedActionDigest), "canonical mode failed after rejected EXECTYPE_TRY");
    }

    /// @notice Guard checks: mode, calldata length, terms length, verifier codehash, delegatecall, constructor.
    function test_negative_guardsAndConstructor() public {
        bytes memory terms = _terms(rosterRoot, policy);
        bytes memory execCalldata = _execCalldata(target, value, callData);

        // Unsupported execution mode (batch)
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.UnsupportedExecutionMode.selector);
        enforcer.beforeHook(terms, validProof, MODE_BATCH, execCalldata, delegationHash, delegator, redeemer);

        // Short execution calldata (< 52 bytes)
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidExecutionCalldata.selector);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, new bytes(51), delegationHash, delegator, redeemer);

        // Malformed terms length & zero rosterRoot
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidTerms.selector);
        enforcer.beforeHook(new bytes(32), validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidTerms.selector);
        enforcer.beforeHook(
            _terms(bytes32(0), policy), validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer
        );

        // Delegatecall rejected
        (bool ok, bytes memory ret) = address(enforcer)
            .delegatecall(
                abi.encodeCall(
                    ICaveatEnforcer.beforeHook,
                    (terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer)
                )
            );
        require(!ok && bytes4(ret) == SlhQuorumCaveatEnforcer.DelegatedCallNotAllowed.selector, "delegatecall accepted");

        // Constructor guards
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidDelegationManager.selector);
        new SlhQuorumCaveatEnforcer(address(0), address(quorumVerifier));
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumVerifier.selector);
        new SlhQuorumCaveatEnforcer(delegationManager, address(0));
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumVerifier.selector);
        new SlhQuorumCaveatEnforcer(delegationManager, redeemer);
        NonErc8569Contract badVerifier = new NonErc8569Contract();
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumVerifier.selector);
        new SlhQuorumCaveatEnforcer(delegationManager, address(badVerifier));
        vm.etch(redeemer, abi.encodePacked(hex"ef0100", address(quorumVerifier)));
        vm.expectRevert(SlhQuorumCaveatEnforcer.InvalidQuorumVerifier.selector);
        new SlhQuorumCaveatEnforcer(delegationManager, redeemer);

        // Mutated verifier codehash rejected
        vm.etch(address(quorumVerifier), hex"60015f5260205ff3");
        vm.prank(delegationManager);
        vm.expectRevert(SlhQuorumCaveatEnforcer.VerifierCodehashMismatch.selector);
        enforcer.beforeHook(terms, validProof, MODE_SINGLE, execCalldata, delegationHash, delegator, redeemer);
    }

    // ------------------------------------------------------------------ helpers

    function _terms(bytes32 root, uint256 pol) private pure returns (bytes memory) {
        return abi.encode(root, pol);
    }

    function _execCalldata(address to, uint256 val, bytes memory data) private pure returns (bytes memory) {
        return abi.encodePacked(to, val, data);
    }

    function _copy(bytes memory data) private pure returns (bytes memory out) {
        out = new bytes(data.length);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(data, 32), mload(data))
        }
    }
}
