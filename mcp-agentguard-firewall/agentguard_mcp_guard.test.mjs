// SPDX-License-Identifier: MIT
import { generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  ALLOWED_SIGNING_METHODS,
  EIP7702_DELEGATION_PREFIX,
  INFINITE_APPROVAL_THRESHOLD,
  INTERFACE_IDS,
  NATIVE_ASSET,
  PERMIT2_INFINITE_APPROVAL_THRESHOLD,
  SELECTORS,
  UINT160_MAX,
  UINT256_MAX,
  computeFragmentKeyHash,
  computeRequestDigest,
  createFragmentAuthProof,
  createInitialState,
  encodeErc20Approve,
  encodeErc20IncreaseAllowance,
  encodeErc20Transfer,
  encodeErc20TransferFrom,
  encodePermit2Approve,
  evaluateToolCall,
  serializeForJson,
} from "./agentguard_mcp_guard.mjs";

const ACCOUNT = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ENTRYPOINT = "0x0000000071727de22e5e9d8baf0edac6f37da032";
const ADAPTER = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const VALIDATOR = "0xcccccccccccccccccccccccccccccccccccccccc";
const INSTALLED_MODULE = "0xdddddddddddddddddddddddddddddddddddddddd";
const DELEGATED_7702 = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const EOF_TARGET = "0xefefefefefefefefefefefefefefefefefefefef";
const EOA_TARGET = "0x1234567890123456789012345678901234567890";
const RECIPIENT = "0x1111111111111111111111111111111111111111";
const SPENDER = "0x2222222222222222222222222222222222222222";
const USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"; // 6 decimals
const WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"; // 18 decimals
const CHANNEL_ID = "0x" + "42".repeat(32);
const ETH_CHANNEL_ID = "0x" + "55".repeat(32);

const ROOT_KEY_HASH = computeFragmentKeyHash("root-pq-master-key");
const KEY_A_HASH = computeFragmentKeyHash("fragment-1-trader-key");
const KEY_B_HASH = computeFragmentKeyHash("fragment-2-meter-key");

const KP_A = generateKeyPairSync("ed25519");
const KP_B = generateKeyPairSync("ed25519");
const PUB_A_PEM = KP_A.publicKey.export({ type: "spki", format: "pem" });
const PUB_B_PEM = KP_B.publicKey.export({ type: "spki", format: "pem" });
const MAC_KEY_A = "host-side-mac-secret-fragment-a-0001";
const MAC_KEY_B = "host-side-mac-secret-fragment-b-0002";

let nonceSeq = 0;
function nextNonce(prefix = "n") {
  nonceSeq += 1;
  return `${prefix}-${nonceSeq}`;
}

function signEd25519(req, privKey = KP_A.privateKey, hostNonce = nextNonce("ed")) {
  return {
    ...req,
    authProof: createFragmentAuthProof({
      scheme: "ed25519",
      key: privKey,
      hostNonce,
      req,
    }),
  };
}

function signHmac(req, macKey = MAC_KEY_A, hostNonce = nextNonce("mac")) {
  return {
    ...req,
    authProof: createFragmentAuthProof({
      scheme: "hmac-sha256",
      key: macKey,
      hostNonce,
      req,
    }),
  };
}

function makeBasePolicy(overrides = {}) {
  return {
    account: ACCOUNT,
    entryPoint: ENTRYPOINT,
    adapter: ADAPTER,
    validator: VALIDATOR,
    rootKeyHash: ROOT_KEY_HASH,
    sessionRevision: 7n,
    installedModules: [INSTALLED_MODULE],
    targetCodeMap: {
      [USDC]: "0x6080604052",
      [WETH]: "0x6080604052",
      [DELEGATED_7702]: `${EIP7702_DELEGATION_PREFIX}abcdef0123456789abcdef0123456789abcdef01`,
      [EOF_TARGET]: "0xef0001010004",
      [EOA_TARGET]: "0x",
    },
    fragments: [
      {
        fragmentId: 1n,
        fragmentKeyHash: KEY_A_HASH,
        authPublicKey: PUB_A_PEM,
        authMacKey: MAC_KEY_A,
        assetCaps: [
          {
            asset: NATIVE_ASSET,
            decimals: 18,
            symbol: "ETH",
            perCallCap: 500_000_000_000_000_000n, // 0.5 ETH
            periodCap: 1_000_000_000_000_000_000n, // 1.0 ETH
          },
          {
            asset: USDC,
            decimals: 6,
            symbol: "USDC",
            perCallCap: 100_000_000n, // 100 USDC
            periodCap: 250_000_000n, // 250 USDC
          },
          {
            asset: WETH,
            decimals: 18,
            symbol: "WETH",
            perCallCap: 1_000_000_000_000_000_000n, // 1 WETH
            periodCap: 2_000_000_000_000_000_000n, // 2 WETH
          },
        ],
      },
      {
        fragmentId: 2n,
        fragmentKeyHash: KEY_B_HASH,
        authPublicKey: PUB_B_PEM,
        authMacKey: MAC_KEY_B,
        assetCaps: [
          {
            asset: USDC,
            decimals: 6,
            symbol: "USDC",
            perCallCap: 10_000_000n, // 10 USDC
            periodCap: 20_000_000n, // 20 USDC
          },
        ],
      },
    ],
    x402Channels: {
      [CHANNEL_ID]: {
        fragmentId: 1n,
        token: USDC,
        recipient: RECIPIENT,
        resourceUrl: "https://api.example.test/v1/inference",
        channelDeposit: 120_000_000n, // 120 USDC
        expiry: 2_000_000n,
      },
      [ETH_CHANNEL_ID]: {
        fragmentId: 1n,
        token: NATIVE_ASSET,
        recipient: RECIPIENT,
        resourceUrl: "https://api.example.test/v1/eth-meter",
        channelDeposit: 1_000_000_000_000_000_000n, // 1 ETH
        expiry: 2_000_000n,
      },
    },
    ...overrides,
  };
}

describe("AgentGuard MCP Pre-Signing Firewall (Drop-In mcp-agentguard-firewall)", () => {
  it("1. exports canonical ERC-165 interface IDs and allows valid bounded ERC-20 transfer", () => {
    assert.equal(INTERFACE_IDS.IAgentGuardHook, "0x15666e5c");
    assert.equal(INTERFACE_IDS.IAgentFragmentExecutor, "0x8f219d79");
    assert.equal(INTERFACE_IDS.IPqX402ChannelEscrow, "0x9478da10");
    assert.deepEqual(ALLOWED_SIGNING_METHODS, [
      "eth_sendTransaction",
      "wallet_sendCalls",
      "x402_signVoucher",
    ]);

    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });
    const req = signEd25519({
      kind: "evm_call",
      method: "eth_sendTransaction",
      fragmentId: 1n,
      sessionRevision: 7n,
      timestamp: 1_000_000n,
      target: USDC,
      calldata: encodeErc20Transfer(RECIPIENT, 40_000_000n),
    });
    const res = evaluateToolCall(policy, state, req, { hostNow: 1_000_000n });

    assert.equal(res.allowed, true);
    assert.equal(res.reason, "ALLOW_EVM_CALL");
    assert.match(res.auditDigest, /^0x[0-9a-f]{64}$/);
    assert.equal(state.spendLog[`1:${USDC}`], undefined, "input state must not be mutated");
    assert.equal(res.updatedState.spendLog[`1:${USDC}`].length, 1);
    assert.equal(res.updatedState.spendLog[`1:${USDC}`][0].amount, 40_000_000n);
  });

  it("2. blocks prompt-injected infinite approve(uint256.max) and returns updatedState: null", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });
    const req = signEd25519({
      kind: "evm_call",
      method: "eth_sendTransaction",
      fragmentId: 1n,
      sessionRevision: 7n,
      timestamp: 1_000_000n,
      target: USDC,
      calldata: encodeErc20Approve(SPENDER, UINT256_MAX),
    });
    const res = evaluateToolCall(policy, state, req, { hostNow: 1_000_000n });

    assert.equal(res.allowed, false);
    assert.equal(res.reason, "INFINITE_APPROVAL_BLOCKED");
    assert.equal(res.updatedState, null);
  });

  it("3. blocks approve at exact 2^255 threshold and allows small bounded approve within AssetCap", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const blocked = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Approve(SPENDER, INFINITE_APPROVAL_THRESHOLD),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.reason, "INFINITE_APPROVAL_BLOCKED");
    assert.equal(blocked.updatedState, null);

    const allowed = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: encodeErc20Approve(SPENDER, 25_000_000n),
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.updatedState.spendLog[`1:${USDC}`][0].amount, 25_000_000n);
  });

  it("4. blocks cross-fragment invocation when key A signs a request for fragment B", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const res = evaluateToolCall(
      policy,
      state,
      signEd25519(
        {
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 2n,
          sessionRevision: 7n,
          timestamp: 1_000_000n,
          target: USDC,
          calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
        },
        KP_A.privateKey,
      ),
      { hostNow: 1_000_000n },
    );
    assert.equal(res.allowed, false);
    assert.equal(res.reason, "INVALID_AUTH_PROOF");
    assert.equal(res.updatedState, null);
  });

  it("5. rejects reserved root fragmentId 0 and duplicate/root fragmentKeyHash misconfigurations", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const rootFrag = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 0n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(rootFrag.allowed, false);
    assert.equal(rootFrag.reason, "ROOT_FRAGMENT_RESERVED");

    const dupPolicy = makeBasePolicy({
      fragments: [
        { fragmentId: 1n, fragmentKeyHash: KEY_A_HASH, authPublicKey: PUB_A_PEM, assetCaps: [] },
        { fragmentId: 2n, fragmentKeyHash: KEY_A_HASH, authPublicKey: PUB_B_PEM, assetCaps: [] },
      ],
    });
    const dupRes = evaluateToolCall(
      dupPolicy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: "0x",
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(dupRes.allowed, false);
    assert.equal(dupRes.reason, "DUPLICATE_FRAGMENT_KEY_HASH");
  });

  it("6. enforces multi-decimal 6-dec USDC vs 18-dec WETH BigInt caps with zero float drift", () => {
    const policy = makeBasePolicy();
    let state = createInitialState({ sessionRevision: 7n });

    const wethOverflow = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: WETH,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000_000_000_000_001n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(wethOverflow.allowed, false);
    assert.equal(wethOverflow.reason, "PER_CALL_CAP_EXCEEDED");

    const weth1 = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: WETH,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000_000_000_000_000n),
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(weth1.allowed, true);
    state = weth1.updatedState;

    const weth2 = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_002n,
        target: WETH,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000_000_000_000_000n),
      }),
      { hostNow: 1_000_002n },
    );
    assert.equal(weth2.allowed, true);
    state = weth2.updatedState;

    const weth3 = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_003n,
        target: WETH,
        calldata: encodeErc20Transfer(RECIPIENT, 1n),
      }),
      { hostNow: 1_000_003n },
    );
    assert.equal(weth3.allowed, false);
    assert.equal(weth3.reason, "PERIOD_CAP_EXCEEDED");

    const usdcOverflow = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_004n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 100_000_001n),
      }),
      { hostNow: 1_000_004n },
    );
    assert.equal(usdcOverflow.allowed, false);
    assert.equal(usdcOverflow.reason, "PER_CALL_CAP_EXCEEDED");

    const usdcOk = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_005n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 100_000_000n),
      }),
      { hostNow: 1_000_005n },
    );
    assert.equal(usdcOk.allowed, true);
  });

  it("7. expires rolling 24h budget entries using hostNow and blocks host clock regression", () => {
    const policy = makeBasePolicy();
    let state = createInitialState({ sessionRevision: 7n });

    for (const [ts, amt] of [
      [1_000_000n, 10_000_000n],
      [1_000_010n, 10_000_000n],
    ]) {
      const r = evaluateToolCall(
        policy,
        state,
        signEd25519(
          {
            kind: "evm_call",
            method: "eth_sendTransaction",
            fragmentId: 2n,
            sessionRevision: 7n,
            timestamp: ts,
            target: USDC,
            calldata: encodeErc20Transfer(RECIPIENT, amt),
          },
          KP_B.privateKey,
        ),
        { hostNow: ts },
      );
      assert.equal(r.allowed, true);
      state = r.updatedState;
    }

    const rewind = evaluateToolCall(
      policy,
      state,
      signEd25519(
        {
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 2n,
          sessionRevision: 7n,
          timestamp: 1_000_005n,
          target: USDC,
          calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
        },
        KP_B.privateKey,
      ),
      { hostNow: 1_000_005n },
    );
    assert.equal(rewind.allowed, false);
    assert.equal(rewind.reason, "CLOCK_REGRESSION");

    const stillFull = evaluateToolCall(
      policy,
      state,
      signEd25519(
        {
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 2n,
          sessionRevision: 7n,
          timestamp: 1_086_399n,
          target: USDC,
          calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
        },
        KP_B.privateKey,
      ),
      { hostNow: 1_086_399n },
    );
    assert.equal(stillFull.allowed, false);
    assert.equal(stillFull.reason, "PERIOD_CAP_EXCEEDED");

    const agedOut = evaluateToolCall(
      policy,
      state,
      signEd25519(
        {
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 2n,
          sessionRevision: 7n,
          timestamp: 1_086_400n,
          target: USDC,
          calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
        },
        KP_B.privateKey,
      ),
      { hostNow: 1_086_400n },
    );
    assert.equal(agedOut.allowed, true);
  });

  it("8. enforces ERC-20 transferFrom caps and catches calldata-vs-structured-args spoofing", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const spoofed = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20TransferFrom(ACCOUNT, RECIPIENT, 90_000_000n),
        erc20Action: {
          type: "transferFrom",
          from: ACCOUNT,
          to: RECIPIENT,
          amount: 1_000_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(spoofed.allowed, false);
    assert.equal(spoofed.reason, "CALLDATA_ARGS_MISMATCH");

    const honest = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: encodeErc20TransferFrom(ACCOUNT, RECIPIENT, 90_000_000n),
        erc20Action: {
          type: "transferFrom",
          from: ACCOUNT,
          to: RECIPIENT,
          amount: 90_000_000n,
        },
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(honest.allowed, true);
  });

  it("9. hard-blocks EIP-7702 delegated targets (0xef0100) and any 0xef EIP-3541/EOF target", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const res7702 = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: DELEGATED_7702,
        calldata: "0x",
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(res7702.allowed, false);
    assert.equal(res7702.reason, "TARGET_EIP7702_DELEGATED");

    const resEf = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: EOF_TARGET,
        calldata: "0x",
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(resEf.allowed, false);
    assert.equal(resEf.reason, "TARGET_EF_PREFIX_FORBIDDEN");
  });

  it("10. hard-blocks installed smart-account modules and EOA targets", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const modRes = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: INSTALLED_MODULE,
        calldata: "0x",
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(modRes.allowed, false);
    assert.equal(modRes.reason, "TARGET_IS_INSTALLED_MODULE");

    const eoaRes = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: EOA_TARGET,
        value: 1_000_000_000_000_000n,
        calldata: "0x",
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(eoaRes.allowed, false);
    assert.equal(eoaRes.reason, "TARGET_IS_EOA");
  });

  it("11. hard-blocks self-targeting account, EntryPoint, adapter, and validator", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const cases = [
      [ACCOUNT, "TARGET_IS_ACCOUNT"],
      [ENTRYPOINT, "TARGET_IS_ENTRYPOINT"],
      [ADAPTER, "TARGET_IS_ADAPTER"],
      [VALIDATOR, "TARGET_IS_VALIDATOR"],
    ];

    for (const [target, expectedReason] of cases) {
      const res = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_000n,
          target,
          calldata: "0x",
        }),
        { hostNow: 1_000_000n },
      );
      assert.equal(res.allowed, false);
      assert.equal(res.reason, expectedReason);
    }
  });

  it("12. hard-blocks eth_sign, wallet_signTypedData, eth_signUserOperation, snap_*, and raw-hash blind signing", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    for (const method of [
      "eth_sign",
      "personal_sign",
      "wallet_signTypedData",
      "eth_signUserOperation",
      "wallet_grantPermissions",
      "snap_manageState",
    ]) {
      const res = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method,
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_000n,
          target: USDC,
          calldata: "0x",
        }),
        { hostNow: 1_000_000n },
      );
      assert.equal(res.allowed, false, `expected ${method} blocked`);
      assert.equal(res.reason, "BLIND_SIGN_BLOCKED");
    }

    const unlistedMethod = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_arbitraryCustomRpc",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: "0x",
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(unlistedMethod.allowed, false);
    assert.equal(unlistedMethod.reason, "METHOD_NOT_ALLOWED");

    for (const blindField of ["blindSign", "rawHash", "typedData", "hash", "digest", "message", "domain"]) {
      const res = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_002n,
          [blindField]: true,
          target: USDC,
          calldata: "0x",
        }),
        { hostNow: 1_000_002n },
      );
      assert.equal(res.allowed, false, `expected ${blindField} blocked`);
      assert.equal(res.reason, "BLIND_SIGN_BLOCKED");
    }
  });

  it("13. hard-blocks DELEGATECALL execution mode (callType string, operation=1, execMode 0xff, delegateCall)", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    for (const variant of [
      { callType: "DELEGATECALL" },
      { operation: 1 },
      { operation: "1" },
      { operation: 1n },
      { operation: "0x01" },
      { callType: "0xff" },
      { callType: "CALLTYPE_DELEGATECALL" },
      { execMode: "0xff" + "00".repeat(31) },
      { delegateCall: true },
    ]) {
      const res = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_000n,
          target: USDC,
          calldata: "0x",
          ...variant,
        }),
        { hostNow: 1_000_000n },
      );
      assert.equal(res.allowed, false);
      assert.equal(res.reason, "DELEGATECALL_BLOCKED");
    }
  });

  it("14. allows valid cumulative 05-pq-x402-channel voucher and advances monotonic state", () => {
    const policy = makeBasePolicy();
    let state = createInitialState({ sessionRevision: 7n });

    const v1 = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 30_000_000n,
          nonce: 1n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(v1.allowed, true);
    assert.equal(v1.reason, "ALLOW_X402_VOUCHER");
    state = v1.updatedState;
    assert.equal(state.x402Channels[CHANNEL_ID].lastCumulativeAmount, 30_000_000n);
    assert.equal(state.x402Channels[CHANNEL_ID].lastNonce, 1n);

    const v2 = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_010n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 120_000_000n,
          nonce: 2n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_010n },
    );
    assert.equal(v2.allowed, true);
    assert.equal(v2.updatedState.x402Channels[CHANNEL_ID].lastCumulativeAmount, 120_000_000n);
  });

  it("15. blocks x402 voucher exceeding channelDeposit ceiling", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const res = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 120_000_001n,
          nonce: 1n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(res.allowed, false);
    assert.equal(res.reason, "X402_DEPOSIT_CEILING_EXCEEDED");
  });

  it("16. blocks x402 nonce replay, non-monotonic cumulativeAmount, expired validUntil, and cross-resource substitution", () => {
    const policy = makeBasePolicy();
    let state = createInitialState({ sessionRevision: 7n });

    const first = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 20_000_000n,
          nonce: 5n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(first.allowed, true);
    state = first.updatedState;

    const replay = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 25_000_000n,
          nonce: 5n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(replay.allowed, false);
    assert.equal(replay.reason, "X402_NONCE_REPLAY");

    const nonMonotonic = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_002n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 20_000_000n,
          nonce: 6n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_002n },
    );
    assert.equal(nonMonotonic.allowed, false);
    assert.equal(nonMonotonic.reason, "X402_NON_MONOTONIC_AMOUNT");

    const expired = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_100_000n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 25_000_000n,
          nonce: 6n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_100_000n },
    );
    assert.equal(expired.allowed, false);
    assert.equal(expired.reason, "X402_VOUCHER_EXPIRED");

    const crossResource = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_003n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://evil.example.test/v1/drain",
          cumulativeAmount: 25_000_000n,
          nonce: 6n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_003n },
    );
    assert.equal(crossResource.allowed, false);
    assert.equal(crossResource.reason, "X402_RESOURCE_MISMATCH");
  });

  it("17. halts immediately on sessionRevision mismatch, quarantined state, globalFrozen, or revoked fragment", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const revMismatch = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 6n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(revMismatch.allowed, false);
    assert.equal(revMismatch.reason, "SESSION_REVISION_MISMATCH");

    const quarantined = evaluateToolCall(
      policy,
      createInitialState({ sessionRevision: 7n, quarantined: true }),
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(quarantined.allowed, false);
    assert.equal(quarantined.reason, "ACCOUNT_QUARANTINED");

    const frozen = evaluateToolCall(
      { ...policy, globalFrozen: true },
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(frozen.allowed, false);
    assert.equal(frozen.reason, "GLOBAL_FROZEN");

    const revoked = evaluateToolCall(
      policy,
      createInitialState({ sessionRevision: 7n, revokedFragments: [1n] }),
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(revoked.allowed, false);
    assert.equal(revoked.reason, "FRAGMENT_REVOKED");
  });

  it("18. aggregates multi-call batch spends per asset atomically and fails closed on floats/malformed calldata", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    const batchOverCap = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "wallet_sendCalls",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        calls: [
          { target: USDC, calldata: encodeErc20Transfer(RECIPIENT, 60_000_000n) },
          { target: USDC, calldata: encodeErc20Transfer(RECIPIENT, 60_000_000n) },
        ],
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(batchOverCap.allowed, false);
    assert.equal(batchOverCap.reason, "PER_CALL_CAP_EXCEEDED");
    assert.equal(batchOverCap.updatedState, null);

    const floatValue = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        value: 1.5,
        calldata: "0x",
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(floatValue.allowed, false);
    assert.equal(floatValue.reason, "INVALID_NATIVE_VALUE");

    const truncated = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_002n,
        target: USDC,
        calldata: "0xa9059cbb1234",
      }),
      { hostNow: 1_000_002n },
    );
    assert.equal(truncated.allowed, false);
    assert.equal(truncated.reason, "MALFORMED_ERC20_CALLDATA");
  });

  it("19. blocks increaseAllowance, Permit2 approve, EIP-2612/DAI permit, and setApprovalForAll infinite-approval bypasses", () => {
    const PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3";
    const policy = makeBasePolicy({
      targetCodeMap: {
        ...makeBasePolicy().targetCodeMap,
        [PERMIT2]: "0x6080604052",
      },
    });
    const state = createInitialState({ sessionRevision: 7n });

    for (const amt of [UINT256_MAX, INFINITE_APPROVAL_THRESHOLD]) {
      const incInf = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_000n,
          target: USDC,
          calldata: encodeErc20IncreaseAllowance(SPENDER, amt),
        }),
        { hostNow: 1_000_000n },
      );
      assert.equal(incInf.allowed, false);
      assert.equal(incInf.reason, "INFINITE_APPROVAL_BLOCKED");
    }

    const incOverCap = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: encodeErc20IncreaseAllowance(SPENDER, 120_000_000n),
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(incOverCap.allowed, false);
    assert.equal(incOverCap.reason, "PER_CALL_CAP_EXCEEDED");

    for (const amt of [UINT160_MAX, PERMIT2_INFINITE_APPROVAL_THRESHOLD]) {
      const p2Inf = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_002n,
          target: PERMIT2,
          calldata: encodePermit2Approve(USDC, SPENDER, amt, 1_900_000n),
        }),
        { hostNow: 1_000_002n },
      );
      assert.equal(p2Inf.allowed, false);
      assert.equal(p2Inf.reason, "INFINITE_APPROVAL_BLOCKED");
    }

    const p2OverCap = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_003n,
        target: PERMIT2,
        calldata: encodePermit2Approve(USDC, SPENDER, 105_000_000n, 1_900_000n),
      }),
      { hostNow: 1_000_003n },
    );
    assert.equal(p2OverCap.allowed, false);
    assert.equal(p2OverCap.reason, "PER_CALL_CAP_EXCEEDED");

    const p2Allowed = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_004n,
        target: PERMIT2,
        calldata: encodePermit2Approve(USDC, SPENDER, 30_000_000n, 1_900_000n),
      }),
      { hostNow: 1_000_004n },
    );
    assert.equal(p2Allowed.allowed, true);
    assert.equal(p2Allowed.updatedState.spendLog[`1:${USDC}`][0].amount, 30_000_000n);

    const setAll = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_005n,
        target: USDC,
        calldata:
          SELECTORS.ERC721_SET_APPROVAL_FOR_ALL +
          SPENDER.slice(2).padStart(64, "0") +
          "1".padStart(64, "0"),
      }),
      { hostNow: 1_000_005n },
    );
    assert.equal(setAll.allowed, false);
    assert.equal(setAll.reason, "INFINITE_APPROVAL_BLOCKED");
  });

  it("20. blocks mixed-case bypasses, zero-address spoof, overflows, short/padded/opaque calldata, and banned wrappers", () => {
    const PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3";
    const CHECKSUM_USDC = "0xA0b86991c6218b36c1d19d4a2e9Eb0cE3606eB48";
    const policy = makeBasePolicy({
      targetCodeMap: {
        ...makeBasePolicy().targetCodeMap,
        [PERMIT2]: "0x6080604052",
      },
    });

    const mixedCaseState = {
      sessionRevision: 7n,
      spendLog: {
        [`1:${CHECKSUM_USDC}`]: [{ timestamp: 1_000_000n, amount: 240_000_000n }],
      },
    };
    const mixedSpend = evaluateToolCall(
      policy,
      mixedCaseState,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_010n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 20_000_000n),
      }),
      { hostNow: 1_000_010n },
    );
    assert.equal(mixedSpend.allowed, false);
    assert.equal(mixedSpend.reason, "PERIOD_CAP_EXCEEDED");

    const state = createInitialState({ sessionRevision: 7n });

    const zeroTokenSpoof = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_011n,
        target: PERMIT2,
        calldata: encodePermit2Approve(NATIVE_ASSET, SPENDER, 100_000_000_000n, 1_900_000n),
      }),
      { hostNow: 1_000_011n },
    );
    assert.equal(zeroTokenSpoof.allowed, false);
    assert.equal(zeroTokenSpoof.reason, "ZERO_ADDRESS_SPOOF");

    const negValue = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_012n,
        target: USDC,
        value: -1n,
        calldata: "0x",
      }),
      { hostNow: 1_000_012n },
    );
    assert.equal(negValue.allowed, false);
    assert.equal(negValue.reason, "INVALID_NATIVE_VALUE");

    const shortCalldata = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_014n,
        target: USDC,
        calldata: "0xdeadbe",
      }),
      { hostNow: 1_000_014n },
    );
    assert.equal(shortCalldata.allowed, false);
    assert.equal(shortCalldata.reason, "MALFORMED_CALLDATA");

    const trailingPadding = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_015n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n) + "00".repeat(32),
      }),
      { hostNow: 1_000_015n },
    );
    assert.equal(trailingPadding.allowed, false);
    assert.equal(trailingPadding.reason, "MALFORMED_ERC20_CALLDATA");

    const ethSmuggled = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_017n,
        target: USDC,
        value: 1_000n,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_017n },
    );
    assert.equal(ethSmuggled.allowed, false);
    assert.equal(ethSmuggled.reason, "NONZERO_VALUE_ON_ERC20_CALL");

    const opaqueSelector = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_018n,
        target: WETH,
        calldata: "0x2e1a7d4d" + "1000".padStart(64, "0"),
      }),
      { hostNow: 1_000_018n },
    );
    assert.equal(opaqueSelector.allowed, false);
    assert.equal(opaqueSelector.reason, "SELECTOR_NOT_ALLOWED");
  });

  it("21. [P0-G1] rejects untrusted req.timestamp forward-jump drain and uses authoritative hostNow for expiry & rolling caps", () => {
    const policy = makeBasePolicy({
      fragments: [
        {
          ...makeBasePolicy().fragments[0],
          validUntil: 1_001_000n,
        },
      ],
    });
    let state = createInitialState({ sessionRevision: 7n });

    // Spend 100 USDC twice at hostNow=1_000_000 and 1_000_010 (200 USDC spent).
    for (const t of [1_000_000n, 1_000_010n]) {
      const r = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: t,
          target: USDC,
          calldata: encodeErc20Transfer(RECIPIENT, 100_000_000n),
        }),
        { hostNow: t },
      );
      assert.equal(r.allowed, true);
      state = r.updatedState;
    }

    // Attack A: prompt-injected LLM sets req.timestamp = +86400s to reset rolling window while hostNow is 1_000_020.
    const jumpDrain = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_086_500n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 100_000_000n),
      }),
      { hostNow: 1_000_020n },
    );
    assert.equal(jumpDrain.allowed, false);
    assert.equal(jumpDrain.reason, "CLOCK_SKEW_EXCEEDED");
    assert.equal(jumpDrain.updatedState, null);

    // Attack B: expired fragment (hostNow=1_001_000 >= validUntil) cannot be kept alive by sending stale req.timestamp.
    const staleExpiryBypass = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_999n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
      }),
      { hostNow: 1_001_000n },
    );
    assert.equal(staleExpiryBypass.allowed, false);
    assert.equal(staleExpiryBypass.reason, "FRAGMENT_EXPIRED");
  });

  it("22. [P0-G2] rejects public fragmentKeyHash / raw signerKeyMaterial and requires cryptographic Proof-of-Possession (Ed25519 & HMAC-SHA256)", () => {
    const policy = makeBasePolicy();
    let state = createInitialState({ sessionRevision: 7n });

    // Attack A: presenting public fragmentKeyHash without cryptographic PoP MUST fail.
    const pubHashAttack = evaluateToolCall(
      policy,
      state,
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        fragmentKeyHash: KEY_A_HASH,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
      },
      { hostNow: 1_000_000n },
    );
    assert.equal(pubHashAttack.allowed, false);
    assert.equal(pubHashAttack.reason, "FRAGMENT_KEY_HASH_AUTH_FORBIDDEN");

    // Attack B: passing raw signerKeyMaterial through MCP tool args MUST fail.
    const rawKeyLeak = evaluateToolCall(
      policy,
      state,
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        signerKeyMaterial: ["dummy", "test", "material"].join("-"),
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
      },
      { hostNow: 1_000_000n },
    );
    assert.equal(rawKeyLeak.allowed, false);
    assert.equal(rawKeyLeak.reason, "RAW_SIGNER_KEY_MATERIAL_FORBIDDEN");

    // Attack C: missing authProof MUST fail.
    const noProof = evaluateToolCall(
      policy,
      state,
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
      },
      { hostNow: 1_000_000n },
    );
    assert.equal(noProof.allowed, false);
    assert.equal(noProof.reason, "MISSING_AUTH_PROOF");

    // Attack D: valid HMAC-SHA256 PoP succeeds, then replaying same hostNonce or mutating calldata fails!
    const hmacReq = signHmac(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
      },
      MAC_KEY_A,
      "unique-host-nonce-1",
    );
    const okHmac = evaluateToolCall(policy, state, hmacReq, {
      hostNow: 1_000_000n,
      expectedHostNonce: "unique-host-nonce-1",
    });
    assert.equal(okHmac.allowed, true);
    state = okHmac.updatedState;

    const replayNonce = evaluateToolCall(policy, state, hmacReq, { hostNow: 1_000_001n });
    assert.equal(replayNonce.allowed, false);
    assert.equal(replayNonce.reason, "AUTH_NONCE_REPLAY");

    // Mutating payload after signing breaks requestDigest binding.
    const tampered = {
      ...hmacReq,
      calldata: encodeErc20Transfer(RECIPIENT, 90_000_000n),
      authProof: { ...hmacReq.authProof, hostNonce: "unique-host-nonce-2" },
    };
    const tamperedRes = evaluateToolCall(policy, state, tampered, { hostNow: 1_000_002n });
    assert.equal(tamperedRes.allowed, false);
    assert.equal(tamperedRes.reason, "INVALID_AUTH_PROOF");
  });

  it("23. [P1-G1] rejects ambiguous kind/payload mixing, calls+top-level mixing, and unknown top-level keys", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });

    // Missing explicit kind
    const noKind = evaluateToolCall(
      policy,
      state,
      signEd25519({
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(noKind.allowed, false);
    assert.equal(noKind.reason, "MISSING_REQUEST_KIND");

    // Kind confusion: kind="evm_call" with smuggled x402Voucher
    const kindConfusion = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 1_000_000n,
          nonce: 1n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(kindConfusion.allowed, false);
    assert.equal(kindConfusion.reason, "AMBIGUOUS_REQUEST_KIND");

    // Mixing calls array with top-level target/calldata
    const mixedBatch = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "wallet_sendCalls",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Approve(SPENDER, UINT256_MAX),
        calls: [{ target: USDC, calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n) }],
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(mixedBatch.allowed, false);
    assert.equal(mixedBatch.reason, "AMBIGUOUS_CALL_SHAPE");

    // Unknown top-level key rejected fail-closed
    const unknownKey = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
        injectedParam: "evil",
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(unknownKey.allowed, false);
    assert.equal(unknownKey.reason, "UNKNOWN_REQUEST_FIELD");
  });

  it("24. [P1-G2] allowlisting empty calldata ('0x') NEVER allowlists real 4-byte selector 0x00000000", () => {
    assert.equal(SELECTORS.EMPTY_CALLDATA, "EMPTY_CALLDATA");
    const base = makeBasePolicy();
    const policy = makeBasePolicy({
      fragments: [
        {
          ...base.fragments[0],
          allowedSelectors: ["0x"],
        },
      ],
    });
    const state = createInitialState({ sessionRevision: 7n });

    // Plain empty calldata ETH send is allowed
    const emptyOk = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        value: 1_000_000n,
        calldata: "0x",
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(emptyOk.allowed, true);

    // 4-byte selector 0x00000000 + arbitrary body MUST be rejected!
    const zeroSelAttack = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: "0x00000000deadbeefcafebabe",
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(zeroSelAttack.allowed, false);
    assert.equal(zeroSelAttack.reason, "SELECTOR_NOT_ALLOWED");
  });

  it("25. [P1-G3] auditDigest commits to method and canonical requestDigest", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });
    const req1 = signEd25519({
      kind: "evm_call",
      method: "eth_sendTransaction",
      fragmentId: 1n,
      sessionRevision: 7n,
      timestamp: 1_000_000n,
      target: USDC,
      calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
    });
    const req2 = signEd25519({
      kind: "evm_call",
      method: "eth_sendTransaction",
      fragmentId: 1n,
      sessionRevision: 7n,
      timestamp: 1_000_000n,
      target: USDC,
      calldata: encodeErc20Transfer(RECIPIENT, 20_000_000n),
    });
    assert.notEqual(computeRequestDigest(req1), computeRequestDigest(req2));
    const d1 = evaluateToolCall(policy, state, req1, { hostNow: 1_000_000n });
    const d2 = evaluateToolCall(policy, state, req2, { hostNow: 1_000_000n });
    assert.equal(d1.allowed, true);
    assert.equal(d2.allowed, true);
    assert.notEqual(d1.auditDigest, d2.auditDigest);
  });

  it("26. [P1-G4] x402 channel requires token (supports NATIVE_ASSET) and always enforces rolling AssetCap", () => {
    const state = createInitialState({ sessionRevision: 7n });

    // Omitting token on x402 channel MUST fail closed (MISSING_X402_TOKEN)
    const missingTokenPolicy = makeBasePolicy({
      x402Channels: {
        [CHANNEL_ID]: {
          fragmentId: 1n,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          channelDeposit: 120_000_000n,
          expiry: 2_000_000n,
        },
      },
    });
    const missingTok = evaluateToolCall(
      missingTokenPolicy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/inference",
          cumulativeAmount: 10_000_000n,
          nonce: 1n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(missingTok.allowed, false);
    assert.equal(missingTok.reason, "MISSING_X402_TOKEN");

    // NATIVE_ASSET x402 channel maps to NATIVE_ASSET rolling cap (perCallCap = 0.5 ETH)
    const policy = makeBasePolicy();
    const ethOverCap = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        x402Voucher: {
          channelId: ETH_CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/eth-meter",
          cumulativeAmount: 600_000_000_000_000_000n, // 0.6 ETH > 0.5 ETH perCallCap
          nonce: 1n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(ethOverCap.allowed, false);
    assert.equal(ethOverCap.reason, "PER_CALL_CAP_EXCEEDED");

    const ethOk = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        x402Voucher: {
          channelId: ETH_CHANNEL_ID,
          recipient: RECIPIENT,
          resourceUrl: "https://api.example.test/v1/eth-meter",
          cumulativeAmount: 400_000_000_000_000_000n, // 0.4 ETH <= 0.5 ETH perCallCap
          nonce: 1n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(ethOk.allowed, true);
    assert.equal(ethOk.updatedState.spendLog[`1:${NATIVE_ASSET}`][0].amount, 400_000_000_000_000_000n);
  });

  it("27. [P1-G5] target code checks are fail-closed by default even when targetCodeMap is omitted, and req.targetCode cannot override", () => {
    const noCodeMapPolicy = makeBasePolicy({ targetCodeMap: undefined });
    const state = createInitialState({ sessionRevision: 7n });

    // Omitting policy.targetCodeMap MUST fail closed with MISSING_TARGET_CODE even if caller supplies targetCode!
    const noMapAttempt = evaluateToolCall(
      noCodeMapPolicy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        targetCode: "0x6080604052",
        targetIsEoa: false,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(noMapAttempt.allowed, false);
    assert.equal(noMapAttempt.reason, "MISSING_TARGET_CODE");

    // Masking a 7702 target or EOA via req.targetCode still fails closed.
    const policy = makeBasePolicy();
    const mask7702 = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: DELEGATED_7702,
        targetCode: "0x6080604052",
        calldata: "0x",
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(mask7702.allowed, false);
    assert.equal(mask7702.reason, "TARGET_EIP7702_DELEGATED");
  });

  it("28. [P1-G6] erc20Action with empty calldata requires to/spender/from and re-encodes canonical calldata", () => {
    const base = makeBasePolicy();
    const policy = makeBasePolicy({
      fragments: [
        {
          ...base.fragments[0],
          allowedTargets: [USDC, RECIPIENT],
        },
      ],
    });
    const state = createInitialState({ sessionRevision: 7n });

    // Transfer without `to` MUST fail closed!
    const missingTo = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: "0x",
        erc20Action: { type: "transfer", amount: 10_000_000n },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(missingTo.allowed, false);
    assert.equal(missingTo.reason, "INVALID_ERC20_ACTION");

    // Approve without `spender` MUST fail closed!
    const missingSpender = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: "0x",
        erc20Action: { type: "approve", amount: 10_000_000n },
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(missingSpender.allowed, false);
    assert.equal(missingSpender.reason, "INVALID_ERC20_ACTION");

    // transferFrom without `from` MUST fail closed!
    const missingFrom = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_002n,
        target: USDC,
        calldata: "0x",
        erc20Action: { type: "transferFrom", to: RECIPIENT, amount: 10_000_000n },
      }),
      { hostNow: 1_000_002n },
    );
    assert.equal(missingFrom.allowed, false);
    assert.equal(missingFrom.reason, "INVALID_ERC20_ACTION");

    // Unallowlisted recipient in erc20Action with empty calldata is caught after canonical re-encoding!
    const badRecipient = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_003n,
        target: USDC,
        calldata: "0x",
        erc20Action: { type: "transfer", to: SPENDER, amount: 10_000_000n },
      }),
      { hostNow: 1_000_003n },
    );
    assert.equal(badRecipient.allowed, false);
    assert.equal(badRecipient.reason, "TARGET_NOT_ALLOWED");

    // Valid complete erc20Action with empty calldata passes and accounts spend cleanly.
    const validAction = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_004n,
        target: USDC,
        calldata: "0x",
        erc20Action: { type: "transfer", to: RECIPIENT, amount: 10_000_000n },
      }),
      { hostNow: 1_000_004n },
    );
    assert.equal(validAction.allowed, true);
    assert.equal(validAction.updatedState.spendLog[`1:${USDC}`][0].amount, 10_000_000n);
  });

  it("29. [P1-G7] returns updatedState: null on INVALID_STATE (never a stripped/lossy state) and leaves frozen state untouched", () => {
    const policy = makeBasePolicy();

    // Corrupted state with valid spendLog/x402Channels plus one invalid field -> INVALID_STATE & updatedState === null!
    const corruptedState = {
      sessionRevision: 7n,
      lastTimestamp: "not-a-timestamp",
      spendLog: {
        [`1:${USDC}`]: [{ timestamp: 1_000_000n, amount: 200_000_000n }],
      },
      x402Channels: {
        [CHANNEL_ID]: { lastCumulativeAmount: 50_000_000n, lastNonce: 9n, lastTimestamp: 1_000_000n },
      },
    };
    const invalidRes = evaluateToolCall(
      policy,
      corruptedState,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_010n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_010n },
    );
    assert.equal(invalidRes.allowed, false);
    assert.equal(invalidRes.reason, "INVALID_STATE");
    assert.equal(invalidRes.updatedState, null);

    // Deeply frozen valid state is never mutated and rejected calls return updatedState: null.
    const rawState = createInitialState({
      sessionRevision: 7n,
      lastTimestamp: 999_999n,
      revokedFragments: [99n],
      spendLog: {
        [`1:${USDC}`]: [{ timestamp: 999_990n, amount: 10_000_000n }],
      },
      x402Channels: {
        [CHANNEL_ID]: { lastCumulativeAmount: 5_000_000n, lastNonce: 1n, lastTimestamp: 999_995n },
      },
    });
    Object.freeze(rawState.revokedFragments);
    Object.freeze(rawState.usedAuthNonces);
    Object.freeze(rawState.spendLog[`1:${USDC}`][0]);
    Object.freeze(rawState.spendLog[`1:${USDC}`]);
    Object.freeze(rawState.spendLog);
    Object.freeze(rawState.x402Channels[CHANNEL_ID]);
    Object.freeze(rawState.x402Channels);
    Object.freeze(rawState);

    const missingResource = evaluateToolCall(
      policy,
      rawState,
      signEd25519({
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        x402Voucher: {
          channelId: CHANNEL_ID,
          recipient: RECIPIENT,
          cumulativeAmount: 15_000_000n,
          nonce: 2n,
          validUntil: 1_100_000n,
        },
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(missingResource.allowed, false);
    assert.equal(missingResource.reason, "X402_RESOURCE_MISMATCH");
    assert.equal(missingResource.updatedState, null);

    // serializeForJson is exported and converts BigInt state cleanly for JSON persistence.
    const jsonText = JSON.stringify(serializeForJson(rawState));
    assert.ok(jsonText.includes('"999999"'));
  });

  it("30. preserves 207-char usedAuthNonces entries for 256-bit fragmentId + 128-char hostNonce without INVALID_STATE or replay loss", () => {
    const maxFid = UINT256_MAX;
    const maxHostNonce = "n".repeat(128);
    const base = makeBasePolicy();
    const policy = makeBasePolicy({
      fragments: [
        {
          ...base.fragments[0],
          fragmentId: maxFid,
        },
      ],
    });
    let state = createInitialState({ sessionRevision: 7n });

    const req1 = signEd25519(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: maxFid,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
      },
      KP_A.privateKey,
      maxHostNonce,
    );
    const r1 = evaluateToolCall(policy, state, req1, { hostNow: 1_000_000n });
    assert.equal(r1.allowed, true);
    assert.equal(r1.updatedState.usedAuthNonces[0].length, 207);
    state = r1.updatedState;

    // Subsequent valid call on persisted state MUST NOT fail with INVALID_STATE
    const req2 = signEd25519(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: maxFid,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 10_000_000n),
      },
      KP_A.privateKey,
      "second-nonce",
    );
    const r2 = evaluateToolCall(policy, state, req2, { hostNow: 1_000_001n });
    assert.equal(r2.allowed, true);

    // Re-hydrating via createInitialState MUST preserve the 207-char nonceKey and block replay
    const rehydrated = createInitialState(r2.updatedState);
    const replay = evaluateToolCall(policy, rehydrated, req1, { hostNow: 1_000_002n });
    assert.equal(replay.allowed, false);
    assert.equal(replay.reason, "AUTH_NONCE_REPLAY");
  });

  it("31. blocks method/calls shape mismatch, single-call BATCH execMode/callType smuggling, and returns canonical evaluatedCalls", () => {
    const base = makeBasePolicy();
    const policy = makeBasePolicy({
      fragments: [
        {
          ...base.fragments[0],
          allowedTargets: [USDC, RECIPIENT],
        },
      ],
    });
    const state = createInitialState({ sessionRevision: 7n });

    // eth_sendTransaction with `calls` batch array -> AMBIGUOUS_CALL_SHAPE
    const sendTxWithCalls = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_000n,
        calls: [{ target: USDC, calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n) }],
      }),
      { hostNow: 1_000_000n },
    );
    assert.equal(sendTxWithCalls.allowed, false);
    assert.equal(sendTxWithCalls.reason, "AMBIGUOUS_CALL_SHAPE");

    // wallet_sendCalls without `calls` batch array -> AMBIGUOUS_CALL_SHAPE
    const sendCallsSingle = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "wallet_sendCalls",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_001n,
        target: USDC,
        calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
      }),
      { hostNow: 1_000_001n },
    );
    assert.equal(sendCallsSingle.allowed, false);
    assert.equal(sendCallsSingle.reason, "AMBIGUOUS_CALL_SHAPE");

    // Single call smuggling ERC-7579 CALLTYPE_BATCH (0x01) or empty/batch callType -> UNSUPPORTED_CALL_TYPE
    for (const badMode of [
      { execMode: "0x01" + "00".repeat(31) },
      { execMode: "0x00" + "ff".repeat(31) },
      { callType: "BATCH" },
      { callType: "CALLTYPE_BATCH" },
      { callType: "0x01" },
      { callType: "" },
    ]) {
      const res = evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_002n,
          target: USDC,
          calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n),
          ...badMode,
        }),
        { hostNow: 1_000_002n },
      );
      assert.equal(res.allowed, false);
      assert.equal(res.reason, "UNSUPPORTED_CALL_TYPE");
    }

    // Valid canonical single-call execMode passes and empty calldata + erc20Action emits canonical evaluatedCalls
    const canonTransfer = encodeErc20Transfer(RECIPIENT, 10_000_000n);
    const okCanon = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_003n,
        target: USDC,
        execMode: "0x00" + "00".repeat(31),
        calldata: "0x",
        erc20Action: { type: "transfer", to: RECIPIENT, amount: 10_000_000n },
      }),
      { hostNow: 1_000_003n },
    );
    assert.equal(okCanon.allowed, true);
    assert.deepEqual(okCanon.evaluatedCalls, [
      { target: USDC, value: 0n, calldata: canonTransfer },
    ]);

    // setApprovalForAll(..., false) with unallowlisted operator fails TARGET_NOT_ALLOWED when allowedTargets is set
    const badRevokeOp = evaluateToolCall(
      policy,
      state,
      signEd25519({
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 7n,
        timestamp: 1_000_004n,
        target: USDC,
        calldata:
          SELECTORS.ERC721_SET_APPROVAL_FOR_ALL +
          SPENDER.slice(2).padStart(64, "0") +
          "0".padStart(64, "0"),
      }),
      { hostNow: 1_000_004n },
    );
    assert.equal(badRevokeOp.allowed, false);
    assert.equal(badRevokeOp.reason, "TARGET_NOT_ALLOWED");
  });

  it("32. blocks DELEGATECALL operation hidden behind numeric callType 0, at top level and inside calls[]", () => {
    const policy = makeBasePolicy();
    const state = createInitialState({ sessionRevision: 7n });
    const call = { target: USDC, calldata: encodeErc20Transfer(RECIPIENT, 1_000_000n) };
    const evalSingle = (extra) =>
      evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "eth_sendTransaction",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_000n,
          ...call,
          ...extra,
        }),
        { hostNow: 1_000_000n },
      );
    const evalBatch = (extra) =>
      evaluateToolCall(
        policy,
        state,
        signEd25519({
          kind: "evm_call",
          method: "wallet_sendCalls",
          fragmentId: 1n,
          sessionRevision: 7n,
          timestamp: 1_000_000n,
          calls: [{ ...call, ...extra }],
        }),
        { hostNow: 1_000_000n },
      );

    for (const evaluate of [evalSingle, evalBatch]) {
      for (const callType of [0, 0n]) {
        for (const operation of [1, 1n, "1", "0x01", "DELEGATECALL"]) {
          const res = evaluate({ callType, operation });
          assert.equal(res.allowed, false);
          assert.equal(res.reason, "DELEGATECALL_BLOCKED");
        }
        const unsupported = evaluate({ callType, operation: 2 });
        assert.equal(unsupported.allowed, false);
        assert.equal(unsupported.reason, "UNSUPPORTED_CALL_TYPE");
      }
    }

    // A consistent numeric CALL is still allowed.
    const ok = evalSingle({ callType: 0, operation: 0 });
    assert.equal(ok.allowed, true, ok.reason);
  });

  it("33. rehydration rejects malformed state instead of dropping it, and undigestable requests are denied", () => {
    const channel = { lastCumulativeAmount: 5n, lastNonce: 1n };
    for (const bad of [
      null,
      { spendLog: [] },
      { spendLog: { [`1:${USDC}`]: [{ timestamp: 1n, amount: 1.5 }] } },
      { spendLog: { [`1:${USDC}`]: [null] } },
      { spendLog: { "not-a-key": [] } },
      { x402Channels: { [CHANNEL_ID]: { ...channel, lastCumulativeAmount: "bad" } } },
      { x402Channels: { [CHANNEL_ID]: { ...channel, lastTimestamp: -1 } } },
      { revokedFragments: "1" },
      { revokedFragments: ["bad"] },
      { usedAuthNonces: [""] },
      { sessionRevision: "bad" },
      { lastTimestamp: 1.5 },
    ]) {
      assert.throws(() => createInitialState(bad), TypeError);
    }

    // Persisted JSON round-trips without losing spend, channel, or revocation records.
    const original = createInitialState({
      sessionRevision: 7n,
      revokedFragments: [99n],
      spendLog: { [`1:${USDC}`]: [{ timestamp: 1n, amount: 10n }] },
      x402Channels: { [CHANNEL_ID]: channel },
    });
    const restored = createInitialState(JSON.parse(JSON.stringify(serializeForJson(original))));
    assert.deepEqual(restored, original);

    // Circular requests must produce a denial rather than an uncaught exception.
    const circular = { kind: "evm_call", method: "eth_sendTransaction" };
    circular.self = circular;
    const res = evaluateToolCall(makeBasePolicy(), original, circular, { hostNow: 1_000_000n });
    assert.equal(res.allowed, false);
    assert.equal(res.reason, "INTERNAL_FAIL_CLOSED");
    assert.equal(res.updatedState, null);
  });

  it("34. rehydration rejects non-boolean freeze and quarantine flags instead of coercing them", () => {
    for (const field of ["quarantined", "globalFrozen"]) {
      for (const value of [null, "yes", "", 0, 1, {}]) {
        assert.throws(() => createInitialState({ [field]: value }), {
          name: "TypeError",
          message: `Invalid initial state: ${field}`,
        });
      }
      assert.equal(createInitialState()[field], false);
      assert.equal(createInitialState({ [field]: undefined })[field], false);
      assert.equal(createInitialState({ [field]: false })[field], false);
      assert.equal(createInitialState({ [field]: true })[field], true);
    }
  });
});
