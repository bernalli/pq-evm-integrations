// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SafeErc7913SlhOwner} from "../src/SafeErc7913SlhOwner.sol";
import {Erc7913SlhVerifier} from "../src/vendor/Erc7913SlhVerifier.sol";
import {GlauxSlhVerifier} from "../src/vendor/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "../src/vendor/ISlhDsaVerifier.sol";

interface Vm {
    function chainId(uint256 id) external;
    function deal(address account, uint256 balance) external;
    function etch(address account, bytes calldata code) external;
    function expectRevert() external;
    function expectRevert(bytes4 selector) external;
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function parseJsonAddress(string calldata json, string calldata key) external pure returns (address);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function prank(address sender) external;
    function readFile(string calldata path) external view returns (string memory);
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

interface ISafe {
    function VERSION() external view returns (string memory);
    function masterCopy() external view returns (address);
    function setup(address[] calldata, uint256, address, bytes calldata, address, address, uint256, address) external;
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function nonce() external view returns (uint256);
    function getTransactionHash(
        address,
        uint256,
        bytes calldata,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        uint256
    ) external view returns (bytes32);
    function execTransaction(
        address,
        uint256,
        bytes calldata,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        bytes calldata
    ) external payable returns (bool);
}

interface ISafeMessageHandler {
    function getMessageHash(bytes calldata message) external view returns (bytes32);
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

contract FixtureRuntime {
    constructor(bytes memory runtime, address singleton, bool lockSingleton) {
        assembly ("memory-safe") {
            if lockSingleton { sstore(4, 1) }
            if singleton { sstore(0, singleton) }
            return(add(runtime, 32), mload(runtime))
        }
    }
}

/// @title Safe 1.5.0 FIPS 205 SLH-DSA-SHA2-128s Benchmark & Negative Verification Suite
/// @notice Offline benchmark comparing Safe 1.5.0 + SafeErc7913SlhOwner + GlauxSlhVerifier
///         against leanSPHINCS reference figures for safe-fndn/safe-modules#569/#570 and #1195.
contract SafeSlhOwnerBench {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string private constant SAFE_FIXTURE = "test/fixtures/safe-signatures.json";
    string private constant ACVP_FIXTURE = "test/fixtures/acvp-case162.json";
    address private constant DEPLOYER = address(0x1234);
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant LEGACY_MAGIC = 0x20c13b0b;
    bytes4 private constant INVALID = 0xffffffff;
    bytes32 private constant GLAUX_CODEHASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;

    ISafe private safe;
    ISafeMessageHandler private handler;
    SafeErc7913SlhOwner private owner;
    Erc7913SlhVerifier private verifier;
    address private glaux;
    address private recipient;
    uint256 private value;
    bytes32 private publicKey;
    bytes32 private txHash;
    bytes32 private preview;
    bytes32 private messageId;

    event log_string(string message);
    event log_named_uint(string name, uint256 value);

    function setUp() public {
        string memory fixture = vm.readFile(SAFE_FIXTURE);
        vm.chainId(vm.parseJsonUint(fixture, ".chainId"));
        recipient = vm.parseJsonAddress(fixture, ".recipient");
        value = vm.parseJsonUint(fixture, ".value");
        publicKey = vm.parseJsonBytes32(fixture, ".publicKey");
        txHash = vm.parseJsonBytes32(fixture, ".txHash");
        preview = vm.parseJsonBytes32(fixture, ".preview");
        messageId = vm.parseJsonBytes32(fixture, ".messageId");

        bytes memory singletonCode = vm.readFileBinary("test/fixtures/safe-1.5.0/Safe.bin");
        address singleton = address(new FixtureRuntime(singletonCode, address(0), true));
        require(singleton.codehash == 0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2, "Safe.bin");

        bytes memory proxyCode = vm.readFileBinary("test/fixtures/safe-1.5.0/SafeProxy.bin");
        vm.prank(DEPLOYER);
        safe = ISafe(address(new FixtureRuntime(proxyCode, singleton, false)));
        require(address(safe) == vm.parseJsonAddress(fixture, ".safe"), "Safe proxy address");
        require(keccak256(bytes(safe.VERSION())) == keccak256("1.5.0"), "Safe 1.5.0");

        // Restore the solc 0.8.28 CBOR trailer matching the pinned 2,058-byte GlauxSlhVerifier runtime.
        bytes memory glauxCode = bytes.concat(type(GlauxSlhVerifier).runtimeCode, hex"fea164736f6c634300081c000a");
        glaux = address(new FixtureRuntime(glauxCode, address(0), false));
        require(glaux.code.length == 2058 && glaux.codehash == GLAUX_CODEHASH, "pinned GlauxSlhVerifier");

        vm.prank(DEPLOYER);
        verifier = new Erc7913SlhVerifier(glaux, GLAUX_CODEHASH, address(0));
        require(address(verifier) == vm.parseJsonAddress(fixture, ".verifier"), "verifier address");

        owner = new SafeErc7913SlhOwner(address(verifier), publicKey);

        bytes memory handlerCode = vm.readFileBinary("test/fixtures/safe-1.5.0/CompatibilityFallbackHandler.bin");
        handler = ISafeMessageHandler(address(new FixtureRuntime(handlerCode, address(0), false)));
        address[] memory owners = new address[](1);
        owners[0] = address(owner);
        safe.setup(owners, 1, address(0), "", address(handler), address(0), 0, address(0));
        vm.deal(address(safe), value);
    }

    // ------------------------------------------------------------------ positive & benchmark tests

    /// @notice Verifies NIST FIPS 205 ACVP sigGen-tg19 case 162 (0xa2) directly on GlauxSlhVerifier
    ///         and verifies its keccak256(message) derived signature through SafeErc7913SlhOwner.
    function test_acvpPureAndSafeOwnerVerification() public {
        string memory acvp = vm.readFile(ACVP_FIXTURE);
        bytes memory pk = vm.parseJsonBytes(acvp, ".pk");
        bytes memory ctx = vm.parseJsonBytes(acvp, ".context");
        bytes memory message = vm.parseJsonBytes(acvp, ".message");
        bytes memory sig = vm.parseJsonBytes(acvp, ".signature");
        bytes memory derivedSig = vm.parseJsonBytes(acvp, ".derivedKeccakSignature");

        require(pk.length == 32 && ctx.length == 0 && sig.length == 7856 && derivedSig.length == 7856, "ACVP sizes");

        bool pureOk = ISlhDsaVerifier(glaux).verifyPure(pk, ctx, message, sig);
        (, uint64 pureGas,,,) = vm.lastCallGas();
        require(pureOk, "ACVP case 162 pure verification");

        bytes32 acvpPk = bytes32(pk);
        SafeErc7913SlhOwner acvpOwner = new SafeErc7913SlhOwner(address(verifier), acvpPk);
        bytes memory envelope = abi.encode(abi.encodePacked(address(verifier), acvpPk), derivedSig);
        bytes32 digest = keccak256(message);

        bytes4 verdict1271 = acvpOwner.isValidSignature(digest, envelope);
        (, uint64 ownerGas,,,) = vm.lastCallGas();
        require(verdict1271 == ERC1271_MAGIC, "ACVP owner ERC-1271");

        bytes4 verdictLegacy = acvpOwner.isValidSignature(message, envelope);
        require(verdictLegacy == LEGACY_MAGIC, "ACVP owner legacy ERC-1271");

        emit log_named_uint("GlauxSlhVerifier runtime bytes", glaux.code.length);
        emit log_named_uint("GlauxSlhVerifier ACVP case 162 verifyPure gas", pureGas);
        emit log_named_uint("SafeErc7913SlhOwner ACVP derived ERC-1271 gas", ownerGas);
    }

    /// @notice Executes a real 1-of-1 Safe 1.5.0 ETH transfer + ERC-1271 message check and prints
    ///         the side-by-side comparison table against leanSPHINCS targets.
    function test_safe150ExecAndComparisonTable() public {
        // 1. Direct owner ERC-1271 check
        bytes memory msgEnvelope = _envelope(".messageEnvelope");
        bytes4 ownerVerdict = owner.isValidSignature(messageId, msgEnvelope);
        (, uint64 ownerExecGas,,,) = vm.lastCallGas();
        require(ownerVerdict == ERC1271_MAGIC, "owner ERC-1271");

        // 2. Safe 1.5.0 CompatibilityFallbackHandler ERC-1271 check
        ISafeMessageHandler safeHandler = ISafeMessageHandler(address(safe));
        require(safeHandler.getMessageHash(abi.encode(preview)) == messageId, "SafeMessage hash");
        bytes4 safeVerdict = safeHandler.isValidSignature(preview, _safeSignature(msgEnvelope));
        (, uint64 safe1271Gas,,,) = vm.lastCallGas();
        require(safeVerdict == ERC1271_MAGIC, "Safe 1.5.0 ERC-1271");

        // 3. Safe 1.5.0 execTransaction (1-of-1 ETH transfer)
        require(_safeTxHash() == txHash, "SafeTx hash");
        bytes memory execData = abi.encodeCall(
            ISafe.execTransaction,
            (recipient, value, "", 0, 0, 0, 0, address(0), address(0), _safeSignature(_txEnvelope()))
        );
        uint256 beforeBal = recipient.balance;
        (bool ok, bytes memory ret) = address(safe).call(execData);
        (, uint64 execTxGas,,,) = vm.lastCallGas();
        require(ok && abi.decode(ret, (bool)), "Safe execTransaction");
        require(recipient.balance == beforeBal + value && safe.nonce() == 1, "Safe state update");

        emit log_string("=====================================================================================================");
        emit log_string("Safe PQ Co-Signer Comparison: leanSPHINCS (#569/#570, #1195, glaux-eth) vs FIPS 205 SLH-DSA-SHA2-128s");
        emit log_string("-----------------------------------------------------------------------------------------------------");
        emit log_string("| Implementation / PR                    | Spec             | PK (B) | Sig (B) | Verifier (B) | Gas                  |");
        emit log_string("|----------------------------------------|------------------|--------|---------|--------------|----------------------|");
        emit log_string("| safe-modules #569/#570 (legacy)        | leanSPHINCS old  |     36 |   5,646 |          n/a | 290k/390k VGL (4337) |");
        emit log_string("| safe-smart-account #1195 (signer)      | leanSPHINCS-160  |     40 |   6,772 | 85 B proxy   | 76,293 factory gas   |");
        emit log_string("| glaux-eth/leansphincs-verifier v0.1.0  | leanSPHINCS-160  |     40 |   6,772 |        5,692 | 93,140 exec gas      |");
        emit log_string("| glaux-eth/slh-dsa-verifier (this kit)  | FIPS 205 128s    |     32 |   7,856 |        2,058 | measured below       |");
        emit log_string("=====================================================================================================");
        emit log_named_uint("Measured GlauxSlhVerifier runtime bytes", glaux.code.length);
        emit log_named_uint("Measured Erc7913SlhVerifier runtime bytes", address(verifier).code.length);
        emit log_named_uint("Measured SafeErc7913SlhOwner runtime bytes", address(owner).code.length);
        emit log_named_uint("Measured SafeErc7913SlhOwner.isValidSignature gas", ownerExecGas);
        emit log_named_uint("Measured Safe 1.5.0 isValidSignature gas", safe1271Gas);
        emit log_named_uint("Measured Safe 1.5.0 execTransaction gas", execTxGas);
    }

    // ------------------------------------------------------------------ explicit negative tests

    /// @notice 1-bit flip in first, FORS, hypertree, and last byte of SLH-DSA signature MUST fail
    ///         ERC-1271 verification and revert Safe 1.5.0 execTransaction.
    function test_negative_tamperedSignatureBitflip() public {
        uint256[4] memory offsets = [uint256(192), uint256(208), uint256(3120), uint256(8047)];
        for (uint256 i = 0; i < offsets.length; ++i) {
            bytes memory tampered = _txEnvelope();
            tampered[offsets[i]] ^= 0x01;
            require(owner.isValidSignature(txHash, tampered) == INVALID, "tampered sig accepted by owner");

            vm.expectRevert();
            safe.execTransaction(recipient, value, "", 0, 0, 0, 0, address(0), address(0), _safeSignature(tampered));
        }
        require(safe.nonce() == 0, "Safe nonce mutated on failed tx");
    }

    /// @notice Wrong message hash (1-bit flip in digest or altered Safe tx value) MUST fail
    ///         ERC-1271 verification and revert Safe 1.5.0 execTransaction.
    function test_negative_wrongMessageHash() public {
        bytes memory validEnvelope = _txEnvelope();
        bytes32 wrongHash = bytes32(uint256(txHash) ^ 1);
        require(owner.isValidSignature(wrongHash, validEnvelope) == INVALID, "wrong hash accepted");

        // Changing tx value alters the SafeTx EIP-712 hash; Safe MUST revert.
        vm.expectRevert();
        safe.execTransaction(
            recipient, value - 1, "", 0, 0, 0, 0, address(0), address(0), _safeSignature(validEnvelope)
        );
        require(safe.nonce() == 0, "Safe nonce mutated on wrong hash");
    }

    /// @notice Wrong pubkey (mutated in envelope OR mismatched owner instance) MUST fail
    ///         ERC-1271 verification and revert Safe 1.5.0 execTransaction.
    function test_negative_wrongPubkey() public {
        // 1. Mutate pubkey byte inside ERC-7913 envelope.
        bytes memory tamperedPk = _txEnvelope();
        tamperedPk[116] ^= 0x01;
        require(owner.isValidSignature(txHash, tamperedPk) == INVALID, "tampered envelope pk accepted");

        vm.expectRevert();
        safe.execTransaction(recipient, value, "", 0, 0, 0, 0, address(0), address(0), _safeSignature(tamperedPk));

        // 2. Deploy a second owner bound to a different pubkey and submit original valid envelope.
        bytes32 otherPk = bytes32(uint256(publicKey) ^ 1);
        SafeErc7913SlhOwner otherOwner = new SafeErc7913SlhOwner(address(verifier), otherPk);
        require(otherOwner.isValidSignature(txHash, _txEnvelope()) == INVALID, "wrong owner pk accepted");

        // 3. Re-encode envelope claiming otherPk with original signature -> still fails cryptographic verify.
        bytes memory rawSig = _slice(_txEnvelope(), 192, 7856);
        bytes memory forgedEnvelope = abi.encode(abi.encodePacked(address(verifier), otherPk), rawSig);
        require(otherOwner.isValidSignature(txHash, forgedEnvelope) == INVALID, "forged pk envelope accepted");
    }

    /// @notice Tampered NIST ACVP case 162 vector (signature, message, pubkey) MUST be rejected.
    function test_negative_acvpTamperedVector() public {
        string memory acvp = vm.readFile(ACVP_FIXTURE);
        bytes memory pk = vm.parseJsonBytes(acvp, ".pk");
        bytes memory ctx = vm.parseJsonBytes(acvp, ".context");
        bytes memory message = vm.parseJsonBytes(acvp, ".message");
        bytes memory sig = vm.parseJsonBytes(acvp, ".signature");
        bytes memory derivedSig = vm.parseJsonBytes(acvp, ".derivedKeccakSignature");

        sig[0] ^= 0x01;
        require(!ISlhDsaVerifier(glaux).verifyPure(pk, ctx, message, sig), "ACVP flipped sig");
        sig[0] ^= 0x01;

        message[0] ^= 0x01;
        require(!ISlhDsaVerifier(glaux).verifyPure(pk, ctx, message, sig), "ACVP flipped msg");
        message[0] ^= 0x01;

        pk[31] ^= 0x01;
        require(!ISlhDsaVerifier(glaux).verifyPure(pk, ctx, message, sig), "ACVP flipped pk");
        pk[31] ^= 0x01;

        SafeErc7913SlhOwner acvpOwner = new SafeErc7913SlhOwner(address(verifier), bytes32(pk));
        derivedSig[4096] ^= 0x80;
        bytes memory badEnvelope = abi.encode(abi.encodePacked(address(verifier), bytes32(pk)), derivedSig);
        require(acvpOwner.isValidSignature(keccak256(message), badEnvelope) == INVALID, "ACVP flipped derived sig");
    }

    /// @notice Guard checks: delegatecall, verifier codehash mutation, and constructor input validation.
    function test_negative_guardsAndConstructor() public {
        // Delegatecall rejected
        (bool ok, bytes memory ret) =
            address(owner).delegatecall(abi.encodeWithSelector(ERC1271_MAGIC, txHash, _txEnvelope()));
        require(ok && abi.decode(ret, (bytes4)) == INVALID, "delegatecall accepted");

        // Constructor rejects zero verifier, EOA, EIP-7702 delegation, and zero pubkey
        vm.expectRevert(SafeErc7913SlhOwner.InvalidVerifier.selector);
        new SafeErc7913SlhOwner(address(0), publicKey);
        vm.expectRevert(SafeErc7913SlhOwner.InvalidVerifier.selector);
        new SafeErc7913SlhOwner(recipient, publicKey);
        vm.etch(recipient, abi.encodePacked(hex"ef0100", address(verifier)));
        vm.expectRevert(SafeErc7913SlhOwner.InvalidVerifier.selector);
        new SafeErc7913SlhOwner(recipient, publicKey);
        vm.expectRevert(SafeErc7913SlhOwner.InvalidPublicKey.selector);
        new SafeErc7913SlhOwner(address(verifier), bytes32(0));

        // Mutated verifier codehash rejected
        vm.etch(address(verifier), hex"63024ad31860e01b5f5260205ff3");
        require(owner.isValidSignature(txHash, _txEnvelope()) == INVALID, "mutated verifier accepted");
    }

    // ------------------------------------------------------------------ helpers

    function _safeTxHash() private view returns (bytes32) {
        return safe.getTransactionHash(recipient, value, "", 0, 0, 0, 0, address(0), address(0), 0);
    }

    function _envelope(string memory key) private view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile(SAFE_FIXTURE), key);
    }

    function _txEnvelope() private view returns (bytes memory) {
        return _envelope(".txEnvelope");
    }

    function _safeSignature(bytes memory envelope) private view returns (bytes memory) {
        return abi.encodePacked(uint256(uint160(address(owner))), uint256(65), uint8(0), envelope.length, envelope);
    }

    function _slice(bytes memory data, uint256 start, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(data, 32), start), len)
        }
    }
}
