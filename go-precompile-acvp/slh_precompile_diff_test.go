package slhprecompile

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type acvpCorpus struct {
	Source            string       `json:"source"`
	SourceCommit      string       `json:"sourceCommit"`
	ParameterSet      string       `json:"parameterSet"`
	PrecompileAddress string       `json:"precompileAddress"`
	Mode              string       `json:"mode"`
	Count             int          `json:"count"`
	Vectors           []acvpVector `json:"vectors"`
}

type acvpVector struct {
	ID                     string `json:"id"`
	TCID                   int    `json:"tcId"`
	SourceGroup            string `json:"sourceGroup"`
	PK                     string `json:"pk"`
	Context                string `json:"context"`
	Message                string `json:"message"`
	Signature              string `json:"signature"`
	ExpectedEmptyContext   bool   `json:"expectedEmptyContext"`
	ExpectedWithContext    bool   `json:"expectedWithContext"`
	SignatureLengthInvalid bool   `json:"signatureLengthInvalid"`
	Reason                 string `json:"reason"`
}

func loadACVPCorpus(t *testing.T) acvpCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("vectors", "acvp_slh_128s.json"))
	if err != nil {
		t.Fatalf("failed to load ACVP vectors: %v", err)
	}
	var corpus acvpCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("failed to parse ACVP vectors: %v", err)
	}
	if corpus.Count != len(corpus.Vectors) || len(corpus.Vectors) == 0 {
		t.Fatalf("invalid vector count: header=%d actual=%d", corpus.Count, len(corpus.Vectors))
	}
	return corpus
}

func decodeHexField(t *testing.T, label, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
	if err != nil {
		t.Fatalf("invalid hex for %s: %v", label, err)
	}
	return b
}

func assertBool32(t *testing.T, got []byte, want bool, label string) {
	t.Helper()
	if len(got) != 32 {
		t.Fatalf("%s: expected 32-byte output, got %d bytes", label, len(got))
	}
	expected := False32Byte()
	if want {
		expected = True32Byte()
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("%s: expected %x (valid=%v), got %x", label, expected, want, got)
	}
}

func flipBit(src []byte, byteIndex int, mask byte) []byte {
	cp := append([]byte(nil), src...)
	cp[byteIndex] ^= mask
	return cp
}

// RunDifferentialHarness executes all properly framed 7,856-byte NIST ACVP vectors against any
// VerifyFunc (for example (&slhdsaSha2128sVerify{}).Run in 0xPolygon/bor#2516 or an EVM call to
// GlauxSlhVerifier).
//
// Vectors with non-7856-byte signatures (e.g. tc256 7,855 B / tc257 7,857 B) are skipped here
// because 0x0115 uses unframed pk[0:32]||sig[32:7888]||msg[7888:] concatenation; concatenating a
// 7,855 B signature with a non-empty message shifts the slice boundary rather than testing a
// 7,855 B signature. Length-invalid ACVP vectors are verified directly via VerifyPure, and
// truncated <7888 B precompile inputs are tested in TestSlhDsaPrecompileNegativeCases.
func RunDifferentialHarness(t *testing.T, verify VerifyFunc, corpus acvpCorpus) {
	t.Helper()
	for _, v := range corpus.Vectors {
		sig := decodeHexField(t, "signature", v.Signature)
		if v.SignatureLengthInvalid || len(sig) != SLHDSASha2128sSigLen {
			continue
		}
		v := v
		t.Run(v.ID, func(t *testing.T) {
			pk := decodeHexField(t, "pk", v.PK)
			msg := decodeHexField(t, "message", v.Message)
			input := EncodeInput(pk, sig, msg)

			out, err := verify(input)
			if err != nil {
				t.Fatalf("precompile Run returned unexpected error: %v", err)
			}
			assertBool32(t, out, v.ExpectedEmptyContext, v.ID)
		})
	}
}

func TestSlhDsaPrecompileGasFormula(t *testing.T) {
	cases := []struct {
		name     string
		inputLen int
		wantGas  uint64
	}{
		{"empty-input", 0, 41000},
		{"pk-only", 32, 41000},
		{"truncated-7887", 7887, 41000},
		{"empty-msg-7888", 7888, 41000},
		{"msg-1-byte", 7888 + 1, 41012},
		{"msg-32-bytes", 7888 + 32, 41012},
		{"msg-33-bytes", 7888 + 33, 41024},
		{"acvp-tg19-tc162-5746B", 7888 + 5746, 41000 + 12*180},
		{"acvp-tg55-tc474-2932B", 7888 + 2932, 41000 + 12*92},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RequiredGas(make([]byte, tc.inputLen))
			if got != tc.wantGas {
				t.Fatalf("RequiredGas(len=%d) = %d, want %d", tc.inputLen, got, tc.wantGas)
			}
		})
	}
}

func TestSlhDsaPrecompileACVPDiff(t *testing.T) {
	oracle, err := NewOpenSSLOracle()
	if err != nil {
		t.Fatalf("OpenSSL 3.5+ oracle unavailable: %v", err)
	}
	corpus := loadACVPCorpus(t)

	// 1. Run the drop-in 0x0115 precompile harness (empty-context pure mode, all 7,856 B sigs).
	RunDifferentialHarness(t, oracle.Run, corpus)

	// 2. Cross-check non-empty-context vectors (including tc256 7,855 B / tc257 7,857 B length
	//    boundary checks) directly through OpenSSL via VerifyPure so we prove real domain
	//    separation and OpenSSL-level signature-length rejection without Go-side short-circuiting.
	for _, v := range corpus.Vectors {
		ctx := decodeHexField(t, "context", v.Context)
		if len(ctx) == 0 && !v.SignatureLengthInvalid {
			continue
		}
		v := v
		t.Run("with-context/"+v.ID, func(t *testing.T) {
			pk := decodeHexField(t, "pk", v.PK)
			sig := decodeHexField(t, "signature", v.Signature)
			msg := decodeHexField(t, "message", v.Message)
			ok, err := oracle.VerifyPure(pk, sig, msg, ctx)
			if err != nil {
				t.Fatalf("VerifyPure failed: %v", err)
			}
			if ok != v.ExpectedWithContext {
				t.Fatalf("%s with context: got %v, want %v", v.ID, ok, v.ExpectedWithContext)
			}
		})
	}
}

const signEmptyMsgHelperPy = `
import ctypes, ctypes.util, subprocess, sys, tempfile
from pathlib import Path

openssl_bin, lib_arg, ctx_hex = sys.argv[1], sys.argv[2], sys.argv[3]
lib_path = lib_arg if lib_arg else (ctypes.util.find_library("crypto") or "libcrypto.so.3")
lib = ctypes.CDLL(lib_path)

class OsslParam(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_size_t),
        ("return_size", ctypes.c_size_t),
    ]

OSSL_PARAM_OCTET_STRING = 5
SPKI_PREFIX = bytes.fromhex("3030300b0609608648016503040314032100")

lib.BIO_new_mem_buf.argtypes = [ctypes.c_void_p, ctypes.c_int]
lib.BIO_new_mem_buf.restype = ctypes.c_void_p
lib.BIO_free.argtypes = [ctypes.c_void_p]
lib.PEM_read_bio_PrivateKey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
lib.PEM_read_bio_PrivateKey.restype = ctypes.c_void_p
lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
lib.EVP_DigestSignInit_ex.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p,
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p,
]
lib.EVP_DigestSignInit_ex.restype = ctypes.c_int
lib.EVP_DigestSign.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
lib.EVP_DigestSign.restype = ctypes.c_int

with tempfile.TemporaryDirectory() as td:
    sk_pem = Path(td) / "sk.pem"
    pk_der = Path(td) / "pk.der"
    subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-pkeyopt", "hexseed:" + "42" * 48, "-out", str(sk_pem)],
        check=True,
    )
    subprocess.run(
        [openssl_bin, "pkey", "-in", str(sk_pem), "-pubout", "-outform", "DER", "-out", str(pk_der)],
        check=True,
    )
    der = pk_der.read_bytes()
    assert der.startswith(SPKI_PREFIX) and len(der) == len(SPKI_PREFIX) + 32
    pk = der[len(SPKI_PREFIX):]
    pem = sk_pem.read_bytes()

bio = lib.BIO_new_mem_buf(pem, len(pem))
sk = lib.PEM_read_bio_PrivateKey(bio, None, None, None)
lib.BIO_free(bio)
assert sk

ctx = bytes.fromhex(ctx_hex) if ctx_hex else b""
params = None
ctx_buf = None
if ctx:
    ctx_buf = ctypes.create_string_buffer(ctx, len(ctx))
    params = (OsslParam * 2)(
        OsslParam(b"context-string", OSSL_PARAM_OCTET_STRING, ctypes.cast(ctx_buf, ctypes.c_void_p), len(ctx), 0),
        OsslParam(None, 0, None, 0, 0),
    )

mctx = lib.EVP_MD_CTX_new()
assert lib.EVP_DigestSignInit_ex(mctx, None, None, None, None, sk, params) == 1
sig_len = ctypes.c_size_t(0)
assert lib.EVP_DigestSign(mctx, None, ctypes.byref(sig_len), None, 0) == 1
sig_buf = (ctypes.c_ubyte * sig_len.value)()
assert lib.EVP_DigestSign(mctx, sig_buf, ctypes.byref(sig_len), None, 0) == 1
lib.EVP_MD_CTX_free(mctx)
lib.EVP_PKEY_free(sk)
print(pk.hex() + ":" + bytes(sig_buf[:sig_len.value]).hex())
`

func signEmptyMessageForTest(t *testing.T, oracle *OpenSSLOracle, ctx []byte) (pk, sig []byte) {
	t.Helper()
	pythonBin := os.Getenv("PYTHON")
	if pythonBin == "" {
		pythonBin = "python3"
	}
	out, err := exec.Command(pythonBin, "-c", signEmptyMsgHelperPy, oracle.Binary, oracle.Libcrypto, hex.EncodeToString(ctx)).CombinedOutput()
	if err != nil {
		t.Fatalf("failed to sign 0-byte test message via libcrypto: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	parts := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(parts) != 2 {
		t.Fatalf("unexpected helper output: %q", string(out))
	}
	return decodeHexField(t, "empty-msg-pk", parts[0]), decodeHexField(t, "empty-msg-sig", parts[1])
}

func TestSlhDsaPrecompileEmptyMessage7888B(t *testing.T) {
	oracle, err := NewOpenSSLOracle()
	if err != nil {
		t.Fatalf("OpenSSL 3.5+ oracle unavailable: %v", err)
	}

	// 1. Valid 7,888-byte input (pk 32 B || sig 7,856 B || 0-byte msg) MUST return true32Byte, nil
	pk, sig := signEmptyMessageForTest(t, oracle, nil)
	valid7888 := EncodeInput(pk, sig, nil)
	if len(valid7888) != SLHDSASha2128sInputPrefix {
		t.Fatalf("expected 7888 B input, got %d B", len(valid7888))
	}
	if gotGas := oracle.RequiredGas(valid7888); gotGas != SLHDSASha2128sVerifyBaseGas {
		t.Fatalf("RequiredGas(7888) = %d, want %d", gotGas, SLHDSASha2128sVerifyBaseGas)
	}

	out, err := oracle.Run(valid7888)
	if err != nil {
		t.Fatalf("Run(7888 B valid empty-msg) returned unexpected error: %v", err)
	}
	assertBool32(t, out, true, "valid-empty-msg-7888B")

	// 2. Invalid 7,888-byte input (1-bit flip in sig) MUST return false32Byte, nil (never error)
	bad7888 := flipBit(valid7888, SLHDSASha2128sInputPrefix-1, 0x01)
	outBad, err := oracle.Run(bad7888)
	if err != nil {
		t.Fatalf("Run(7888 B invalid empty-msg) returned unexpected error: %v", err)
	}
	assertBool32(t, outBad, false, "invalid-empty-msg-7888B")

	// 3. Domain separation on 0-byte msg: signature created with non-empty context rejects on 0x0115
	ctx := []byte("bor-0x0115-ctx-check")
	ctxPK, ctxSig := signEmptyMessageForTest(t, oracle, ctx)
	ctxInput := EncodeInput(ctxPK, ctxSig, nil)
	outCtx, err := oracle.Run(ctxInput)
	if err != nil {
		t.Fatalf("Run(7888 B non-empty-ctx) returned unexpected error: %v", err)
	}
	assertBool32(t, outCtx, false, "empty-msg-wrong-context-rejected")

	okWithCtx, err := oracle.VerifyPure(ctxPK, ctxSig, nil, ctx)
	if err != nil {
		t.Fatalf("VerifyPure(0-byte msg with matching context) failed: %v", err)
	}
	if !okWithCtx {
		t.Fatal("VerifyPure(0-byte msg with matching context) returned false, want true")
	}
}

func TestSlhDsaPrecompileNegativeCases(t *testing.T) {
	oracle, err := NewOpenSSLOracle()
	if err != nil {
		t.Fatalf("OpenSSL 3.5+ oracle unavailable: %v", err)
	}
	corpus := loadACVPCorpus(t)

	// Pick the first real positive empty-context NIST ACVP vector as our mutation base.
	var base acvpVector
	found := false
	for _, v := range corpus.Vectors {
		if v.ExpectedEmptyContext {
			base = v
			found = true
			break
		}
	}
	if !found {
		t.Fatal("corpus has no positive empty-context ACVP vector")
	}

	pk := decodeHexField(t, "pk", base.PK)
	sig := decodeHexField(t, "signature", base.Signature)
	msg := decodeHexField(t, "message", base.Message)
	validInput := EncodeInput(pk, sig, msg)

	// Sanity check: unmodified vector MUST verify as true32Byte.
	out, err := oracle.Run(validInput)
	if err != nil {
		t.Fatalf("valid baseline failed: %v", err)
	}
	assertBool32(t, out, true, "valid-baseline")

	negatives := []struct {
		name  string
		input []byte
	}{
		{"truncated-empty", []byte{}},
		{"truncated-pk-only-32B", pk},
		{"truncated-7887B", validInput[:SLHDSASha2128sInputPrefix-1]},
		{"invalid-empty-msg-7888B-all-zero-sig", EncodeInput(pk, make([]byte, SLHDSASha2128sSigLen), nil)},
		{"1bit-flip-sig-R-byte0", flipBit(validInput, SLHDSASha2128sPKLen+0, 0x01)},
		{"1bit-flip-sig-FORS-byte128", flipBit(validInput, SLHDSASha2128sPKLen+128, 0x01)},
		{"1bit-flip-sig-HT-last", flipBit(validInput, SLHDSASha2128sInputPrefix-1, 0x01)},
		{"1bit-flip-message", flipBit(validInput, SLHDSASha2128sInputPrefix, 0x01)},
		{"wrong-pubkey-1bit-flip", flipBit(validInput, 0, 0x01)},
		{"wrong-pubkey-all-zero", EncodeInput(make([]byte, SLHDSASha2128sPKLen), sig, msg)},
		{"swapped-order-pk-msg-sig", EncodeInput(pk, msg, sig)},
		{"unexpected-algo-id-prefix-byte", append([]byte{0x00}, validInput...)},
	}

	for _, tc := range negatives {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got, err := oracle.Run(tc.input)
			if err != nil {
				t.Fatalf("negative case %s returned error %v; bor 0x0115 must return false32Byte, nil", tc.name, err)
			}
			assertBool32(t, got, false, tc.name)
		})
	}
}

func TestSlhDsaPrecompileOutputIsolationAndDeterminism(t *testing.T) {
	oracle, err := NewOpenSSLOracle()
	if err != nil {
		t.Fatalf("OpenSSL 3.5+ oracle unavailable: %v", err)
	}
	corpus := loadACVPCorpus(t)
	v := corpus.Vectors[0]
	input := EncodeInput(
		decodeHexField(t, "pk", v.PK),
		decodeHexField(t, "signature", v.Signature),
		decodeHexField(t, "message", v.Message),
	)

	gas1 := oracle.RequiredGas(input)
	out1, err := oracle.Run(input)
	if err != nil {
		t.Fatalf("first Run failed: %v", err)
	}
	assertBool32(t, out1, v.ExpectedEmptyContext, "first-run")

	// Mutate caller's returned slice to ensure precompile returns a fresh copy (cache-safe).
	out1[31] ^= 0xff

	gas2 := oracle.RequiredGas(input)
	out2, err := oracle.Run(input)
	if err != nil {
		t.Fatalf("second Run failed: %v", err)
	}
	if gas1 != gas2 {
		t.Fatalf("gas mismatch across identical calls: %d vs %d", gas1, gas2)
	}
	assertBool32(t, out2, v.ExpectedEmptyContext, "second-run")
}

type xlayerCorpus struct {
	Source            string         `json:"source"`
	ParameterSet      string         `json:"parameterSet"`
	PrecompileAddress string         `json:"precompileAddress"`
	WireLayout        string         `json:"wireLayout"`
	Mode              string         `json:"mode"`
	FlatGas           uint64         `json:"flatGas"`
	Count             int            `json:"count"`
	Vectors           []xlayerVector `json:"vectors"`
}

type xlayerVector struct {
	ID                  string `json:"id"`
	PK                  string `json:"pk"`
	Context             string `json:"context"`
	Message             string `json:"message"`
	Signature           string `json:"signature"`
	ExpectedXLayer      bool   `json:"expectedXLayer"`
	ExpectedWithContext bool   `json:"expectedWithContext"`
	Reason              string `json:"reason"`
}

func loadXLayerCorpus(t *testing.T) xlayerCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("vectors", "xlayer_slh_128s_32b.json"))
	if err != nil {
		t.Fatalf("failed to load X Layer 32B vectors: %v", err)
	}
	var corpus xlayerCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("failed to parse X Layer 32B vectors: %v", err)
	}
	if corpus.Count != len(corpus.Vectors) || len(corpus.Vectors) == 0 {
		t.Fatalf("invalid X Layer vector count: header=%d actual=%d", corpus.Count, len(corpus.Vectors))
	}
	if corpus.PrecompileAddress != XLayerPrecompileAddress {
		t.Fatalf("unexpected X Layer address: got %s want %s", corpus.PrecompileAddress, XLayerPrecompileAddress)
	}
	if corpus.FlatGas != XLayerVerifyFlatGas {
		t.Fatalf("unexpected X Layer flatGas: got %d want %d", corpus.FlatGas, XLayerVerifyFlatGas)
	}
	return corpus
}

// RunXLayerDifferentialHarness executes the fixed 7,920-byte (pk(32)||msg(32)||sig(7856)) OKX X Layer
// corpus against any VerifyFunc (for example XLayerOpenSSLOracle.Run or a live eth_call wrapper
// targeting 0x786c617965720000000000000000000000000101 on chainId 1952 / 196).
func RunXLayerDifferentialHarness(t *testing.T, verify VerifyFunc, corpus xlayerCorpus) {
	t.Helper()
	for _, v := range corpus.Vectors {
		v := v
		t.Run(v.ID, func(t *testing.T) {
			pk := decodeHexField(t, "pk", v.PK)
			msg := decodeHexField(t, "message", v.Message)
			sig := decodeHexField(t, "signature", v.Signature)
			if len(pk) != SLHDSASha2128sPKLen || len(msg) != XLayerMsgLen || len(sig) != SLHDSASha2128sSigLen {
				t.Fatalf("%s: unexpected field lengths pk=%d msg=%d sig=%d", v.ID, len(pk), len(msg), len(sig))
			}
			input := EncodeXLayerInput(pk, msg, sig)
			if len(input) != XLayerInputLen {
				t.Fatalf("%s: expected 7920 B X Layer input, got %d B", v.ID, len(input))
			}

			out, err := verify(input)
			if err != nil {
				t.Fatalf("%s: X Layer Run returned unexpected error: %v", v.ID, err)
			}
			assertBool32(t, out, v.ExpectedXLayer, v.ID)
		})
	}
}

func TestXLayerPrecompileGasFormulaAndMetadata(t *testing.T) {
	if XLayerPrecompileAddress != "0x786c617965720000000000000000000000000101" {
		t.Fatalf("unexpected X Layer precompile address: %s", XLayerPrecompileAddress)
	}
	if XLayerTestnetChainID != 1952 || XLayerTestnetBlock != 48577000 {
		t.Fatalf("unexpected X Layer testnet activation: chain=%d block=%d", XLayerTestnetChainID, XLayerTestnetBlock)
	}
	if XLayerMainnetChainID != 196 || XLayerMainnetBlock != 79227000 {
		t.Fatalf("unexpected X Layer mainnet activation: chain=%d block=%d", XLayerMainnetChainID, XLayerMainnetBlock)
	}
	if XLayerInputLen != 7920 {
		t.Fatalf("expected XLayerInputLen=7920, got %d", XLayerInputLen)
	}
	for _, n := range []int{0, 32, 64, 7919, 7920, 7921, 16384} {
		if got := RequiredGasXLayer(make([]byte, n)); got != 30000 {
			t.Fatalf("RequiredGasXLayer(len=%d) = %d, want 30000", n, got)
		}
	}
}

func TestXLayerPrecompileVectorsAndDomainSeparation(t *testing.T) {
	xlayer, err := NewXLayerOpenSSLOracle()
	if err != nil {
		t.Fatalf("OpenSSL 3.5+ oracle unavailable: %v", err)
	}
	corpus := loadXLayerCorpus(t)

	// 1. Run the OKX X Layer 7,920-byte harness (pk(32)||msg(32)||sig(7856), empty context).
	RunXLayerDifferentialHarness(t, xlayer.Run, corpus)

	// 2. Verify domain separation on non-empty-context vectors and cross-profile parity with Bor 0x0115.
	for _, v := range corpus.Vectors {
		v := v
		t.Run("cross-check/"+v.ID, func(t *testing.T) {
			pk := decodeHexField(t, "pk", v.PK)
			msg := decodeHexField(t, "message", v.Message)
			sig := decodeHexField(t, "signature", v.Signature)
			ctx := decodeHexField(t, "context", v.Context)

			okCtx, err := xlayer.Oracle.VerifyPure(pk, sig, msg, ctx)
			if err != nil {
				t.Fatalf("VerifyPure failed: %v", err)
			}
			if okCtx != v.ExpectedWithContext {
				t.Fatalf("%s VerifyPure(ctx): got %v, want %v", v.ID, okCtx, v.ExpectedWithContext)
			}

			// Re-encode the exact same 32 B vector into Polygon Bor 0x0115 wire order (pk||sig||msg).
			borOut, err := xlayer.Oracle.Run(EncodeInput(pk, sig, msg))
			if err != nil {
				t.Fatalf("Bor Run failed: %v", err)
			}
			assertBool32(t, borOut, v.ExpectedXLayer, "bor-parity/"+v.ID)
		})
	}
}

func TestXLayerPrecompileNegativeCases(t *testing.T) {
	xlayer, err := NewXLayerOpenSSLOracle()
	if err != nil {
		t.Fatalf("OpenSSL 3.5+ oracle unavailable: %v", err)
	}
	corpus := loadXLayerCorpus(t)

	var validVec, ctxVec xlayerVector
	var hasValid, hasCtx bool
	for _, v := range corpus.Vectors {
		if v.ExpectedXLayer && !hasValid {
			validVec = v
			hasValid = true
		}
		if !v.ExpectedXLayer && v.ExpectedWithContext && !hasCtx {
			ctxVec = v
			hasCtx = true
		}
	}
	if !hasValid || !hasCtx {
		t.Fatal("X Layer corpus must contain both a valid empty-context vector and a valid non-empty-context vector")
	}

	pk := decodeHexField(t, "pk", validVec.PK)
	msg := decodeHexField(t, "message", validVec.Message)
	sig := decodeHexField(t, "signature", validVec.Signature)
	valid7920 := EncodeXLayerInput(pk, msg, sig)

	// Baseline sanity check: unmodified 7,920-byte X Layer input MUST return uint256(1), nil.
	out, err := xlayer.Run(valid7920)
	if err != nil {
		t.Fatalf("X Layer valid baseline failed: %v", err)
	}
	assertBool32(t, out, true, "xlayer-valid-7920B")

	ctxInput := EncodeXLayerInput(
		decodeHexField(t, "ctx-pk", ctxVec.PK),
		decodeHexField(t, "ctx-msg", ctxVec.Message),
		decodeHexField(t, "ctx-sig", ctxVec.Signature),
	)

	// Verify ACVP variable-length messages (!= 32 B) return false32Byte on X Layer's fixed 7,920 B gate.
	acvp := loadACVPCorpus(t)
	acvpV := acvp.Vectors[0]
	acvpVarLenInput := EncodeXLayerInput(
		decodeHexField(t, "acvp-pk", acvpV.PK),
		decodeHexField(t, "acvp-msg", acvpV.Message),
		decodeHexField(t, "acvp-sig", acvpV.Signature),
	)

	negatives := []struct {
		name  string
		input []byte
	}{
		{"empty-0B", []byte{}},
		{"short-64B-pk-msg-only", append(append([]byte(nil), pk...), msg...)},
		{"short-7919B", valid7920[:XLayerInputLen-1]},
		{"extra-byte-7921B", append(append([]byte(nil), valid7920...), 0x00)},
		{"bor-order-pk-sig-msg-7920B", EncodeInput(pk, sig, msg)},
		{"all-zero-7920B", make([]byte, XLayerInputLen)},
		{"nonempty-ctx-7920B", ctxInput},
		{"1bit-flip-pk", flipBit(valid7920, 0, 0x01)},
		{"1bit-flip-msg", flipBit(valid7920, SLHDSASha2128sPKLen, 0x01)},
		{"1bit-flip-sig-R-byte0", flipBit(valid7920, SLHDSASha2128sPKLen+XLayerMsgLen, 0x01)},
		{"1bit-flip-sig-HT-last", flipBit(valid7920, XLayerInputLen-1, 0x01)},
		{"acvp-variable-msg-len-rejected", acvpVarLenInput},
	}

	for _, tc := range negatives {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got, err := xlayer.Run(tc.input)
			if err != nil {
				t.Fatalf("X Layer negative case %s returned error %v; precompile must return false32Byte, nil", tc.name, err)
			}
			assertBool32(t, got, false, tc.name)
		})
	}
}

func TestXLayerPrecompileOutputIsolationAndDeterminism(t *testing.T) {
	xlayer, err := NewXLayerOpenSSLOracle()
	if err != nil {
		t.Fatalf("OpenSSL 3.5+ oracle unavailable: %v", err)
	}
	corpus := loadXLayerCorpus(t)
	v := corpus.Vectors[0]
	input := EncodeXLayerInput(
		decodeHexField(t, "pk", v.PK),
		decodeHexField(t, "message", v.Message),
		decodeHexField(t, "signature", v.Signature),
	)

	gas1 := xlayer.RequiredGas(input)
	out1, err := xlayer.Run(input)
	if err != nil {
		t.Fatalf("first X Layer Run failed: %v", err)
	}
	assertBool32(t, out1, v.ExpectedXLayer, "xlayer-first-run")

	out1[31] ^= 0xff

	gas2 := xlayer.RequiredGas(input)
	out2, err := xlayer.Run(input)
	if err != nil {
		t.Fatalf("second X Layer Run failed: %v", err)
	}
	if gas1 != XLayerVerifyFlatGas || gas1 != gas2 {
		t.Fatalf("X Layer gas mismatch: gas1=%d gas2=%d want=%d", gas1, gas2, XLayerVerifyFlatGas)
	}
	assertBool32(t, out2, v.ExpectedXLayer, "xlayer-second-run")
}
