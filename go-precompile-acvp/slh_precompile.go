package slhprecompile

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// PrecompileAddress is the EIP-7587 RIP-range address used by 0xPolygon/bor#2516.
	PrecompileAddress = "0x0000000000000000000000000000000000000115"
	PrecompileName    = "SLHDSASHA2128SVERIFY"

	SLHDSASha2128sPKLen       = 32
	SLHDSASha2128sSigLen      = 7856
	SLHDSASha2128sInputPrefix = SLHDSASha2128sPKLen + SLHDSASha2128sSigLen // 7888 bytes

	// Provisional gas constants matching 0xPolygon/bor#2516 params/protocol_params.go.
	SLHDSASha2128sVerifyBaseGas uint64 = 41000
	SLHDSAVerifyPerWordGas      uint64 = 12

	// OKX X Layer SLH-DSA-SHA2-128s precompile constants (okx/xlayer-reth v0.0.8.2).
	// Wire layout is fixed 7,920 bytes: pk (32 B) || msg (32 B) || sig (7856 B),
	// FIPS 205 pure mode with empty context, flat 30,000 precompile gas, zero-revert
	// (32-byte zero output on invalid signature, wrong length, or non-empty context).
	XLayerPrecompileAddress      = "0x786c617965720000000000000000000000000101"
	XLayerPrecompileName         = "XLAYER_SLHDSASHA2128SVERIFY"
	XLayerTestnetChainID  uint64 = 1952
	XLayerTestnetBlock    uint64 = 48577000
	XLayerMainnetChainID  uint64 = 196
	XLayerMainnetBlock    uint64 = 79227000
	XLayerMsgLen                 = 32
	XLayerInputLen               = SLHDSASha2128sPKLen + XLayerMsgLen + SLHDSASha2128sSigLen // 7920 bytes
	XLayerVerifyFlatGas   uint64 = 30000
)

// DER SubjectPublicKeyInfo prefix for OID 2.16.840.1.101.3.4.3.20 (id-slh-dsa-sha2-128s).
var slhDsaSha2128sSPKIPrefix = mustDecodeHex("3030300b0609608648016503040314032100")

// emptyMsgVerifyPy invokes OpenSSL 3.5+ libcrypto EVP_DigestVerify directly on a 0-byte message.
// OpenSSL's CLI (`apps/pkeyutl.c`) fails on 0-byte `-in` files with "Could not allocate 0 bytes",
// whereas libcrypto's EVP_DigestVerify(md_ctx, sig, sig_len, NULL, 0) implements FIPS 205 empty
// messages cleanly without cgo or third-party Go modules.
const emptyMsgVerifyPy = `
import ctypes, ctypes.util, sys
from pathlib import Path

lib_arg, pub_path, sig_path, ctx_hex = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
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

lib.d2i_PUBKEY.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)), ctypes.c_long]
lib.d2i_PUBKEY.restype = ctypes.c_void_p
lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
lib.EVP_DigestVerifyInit_ex.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p,
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p,
]
lib.EVP_DigestVerifyInit_ex.restype = ctypes.c_int
lib.EVP_DigestVerify.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
lib.EVP_DigestVerify.restype = ctypes.c_int

der = Path(pub_path).read_bytes()
sig = Path(sig_path).read_bytes()
ctx = bytes.fromhex(ctx_hex) if ctx_hex else b""

der_arr = (ctypes.c_ubyte * len(der)).from_buffer_copy(der)
p = ctypes.cast(der_arr, ctypes.POINTER(ctypes.c_ubyte))
pkey = lib.d2i_PUBKEY(None, ctypes.byref(p), len(der))
if not pkey:
    sys.stderr.write("d2i_PUBKEY failed\n")
    sys.exit(2)

mctx = lib.EVP_MD_CTX_new()
if not mctx:
    lib.EVP_PKEY_free(pkey)
    sys.stderr.write("EVP_MD_CTX_new failed\n")
    sys.exit(2)

try:
    params = None
    ctx_buf = None
    if ctx:
        ctx_buf = ctypes.create_string_buffer(ctx, len(ctx))
        params = (OsslParam * 2)(
            OsslParam(b"context-string", OSSL_PARAM_OCTET_STRING, ctypes.cast(ctx_buf, ctypes.c_void_p), len(ctx), 0),
            OsslParam(None, 0, None, 0, 0),
        )
    if lib.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, pkey, params) != 1:
        sys.stderr.write("EVP_DigestVerifyInit_ex failed\n")
        sys.exit(2)
    sig_ptr = ctypes.create_string_buffer(sig, len(sig)) if len(sig) > 0 else None
    rc = lib.EVP_DigestVerify(mctx, sig_ptr, len(sig), None, 0)
    if rc == 1:
        sys.stdout.write("VERIFIED\n")
        sys.exit(0)
    elif rc == 0:
        sys.stdout.write("REJECTED\n")
        sys.exit(1)
    else:
        sys.stderr.write(f"EVP_DigestVerify error rc={rc}\n")
        sys.exit(2)
finally:
    lib.EVP_MD_CTX_free(mctx)
    lib.EVP_PKEY_free(pkey)
`

// True32Byte returns a fresh 32-byte big-endian uint256(1) output slice.
func True32Byte() []byte {
	out := make([]byte, 32)
	out[31] = 1
	return out
}

// False32Byte returns a fresh 32-byte zero output slice.
func False32Byte() []byte {
	return make([]byte, 32)
}

// VerifyFunc matches the exact precompile Run(input []byte) ([]byte, error) signature in bor/geth.
// Drop in (&slhdsaSha2128sVerify{}).Run directly to run the NIST ACVP differential harness.
type VerifyFunc func(input []byte) ([]byte, error)

// Precompile mirrors the go-ethereum / bor PrecompiledContract interface.
type Precompile interface {
	RequiredGas(input []byte) uint64
	Run(input []byte) ([]byte, error)
	Name() string
}

// EncodeInput builds the exact 0x0115 wire layout: pk (32 B) || sig (7856 B) || msg.
func EncodeInput(pk, sig, msg []byte) []byte {
	out := make([]byte, 0, len(pk)+len(sig)+len(msg))
	out = append(out, pk...)
	out = append(out, sig...)
	out = append(out, msg...)
	return out
}

// EncodeXLayerInput builds the OKX X Layer 0x786c617965720000000000000000000000000101 wire layout:
// pk (32 B) || msg (32 B) || sig (7856 B) = 7,920 bytes exact.
func EncodeXLayerInput(pk, msg, sig []byte) []byte {
	out := make([]byte, 0, len(pk)+len(msg)+len(sig))
	out = append(out, pk...)
	out = append(out, msg...)
	out = append(out, sig...)
	return out
}

// RequiredGas computes 41000 + 12 * ((len(msg) + 31) / 32), where msg = input[7888:] when len(input) > 7888.
func RequiredGas(input []byte) uint64 {
	if len(input) <= SLHDSASha2128sInputPrefix {
		return SLHDSASha2128sVerifyBaseGas
	}
	msgLen := uint64(len(input) - SLHDSASha2128sInputPrefix)
	words := (msgLen + 31) / 32
	return SLHDSASha2128sVerifyBaseGas + words*SLHDSAVerifyPerWordGas
}

// RequiredGasXLayer returns the flat 30,000 gas cost of OKX X Layer's SLH-DSA-SHA2-128s precompile.
func RequiredGasXLayer(_ []byte) uint64 {
	return XLayerVerifyFlatGas
}

// OpenSSLOracle implements the 0x0115 precompile specification using a real OpenSSL 3.5+ binary
// (and its companion libcrypto for 0-byte messages) as a FIPS 205 reference verifier.
type OpenSSLOracle struct {
	Binary    string
	Libcrypto string
}

// NewOpenSSLOracle locates an OpenSSL 3.5+ binary supporting SLH-DSA-SHA2-128s.
func NewOpenSSLOracle() (*OpenSSLOracle, error) {
	bin := os.Getenv("OPENSSL")
	if bin == "" {
		const homebrew = "/opt/homebrew/opt/openssl@3/bin/openssl"
		if info, err := os.Stat(homebrew); err == nil && !info.IsDir() {
			bin = homebrew
		} else {
			bin = "openssl"
		}
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return nil, fmt.Errorf("openssl binary not found (%q): %w", bin, err)
	}
	out, err := exec.Command(resolved, "list", "-signature-algorithms").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("openssl list failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), "SLH-DSA-SHA2-128s") {
		return nil, fmt.Errorf("%s does not support SLH-DSA-SHA2-128s", resolved)
	}
	return &OpenSSLOracle{
		Binary:    resolved,
		Libcrypto: resolveLibcrypto(resolved),
	}, nil
}

func resolveLibcrypto(opensslBin string) string {
	var dirs []string
	dirs = append(dirs, filepath.Dir(opensslBin))
	if realBin, err := filepath.EvalSymlinks(opensslBin); err == nil && realBin != opensslBin {
		dirs = append(dirs, filepath.Dir(realBin))
	}
	relNames := []string{
		filepath.Join("..", "lib", "libcrypto.3.dylib"),
		filepath.Join("..", "lib", "libcrypto.dylib"),
		filepath.Join("..", "lib", "libcrypto.so.3"),
		filepath.Join("..", "lib64", "libcrypto.so.3"),
		filepath.Join("..", "lib", "libcrypto.so"),
	}
	for _, d := range dirs {
		for _, rel := range relNames {
			cand := filepath.Clean(filepath.Join(d, rel))
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand
			}
		}
	}
	for _, fallback := range []string{
		"/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
		"/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
	} {
		if info, err := os.Stat(fallback); err == nil && !info.IsDir() {
			return fallback
		}
	}
	return ""
}

// XLayerOpenSSLOracle implements the OKX X Layer SLH-DSA-SHA2-128s precompile specification
// (0x786c617965720000000000000000000000000101, okx/xlayer-reth v0.0.8.2) using OpenSSL 3.5+.
type XLayerOpenSSLOracle struct {
	Oracle *OpenSSLOracle
}

// XLayer returns an OKX X Layer profile adapter backed by this OpenSSL oracle.
func (o *OpenSSLOracle) XLayer() *XLayerOpenSSLOracle {
	return &XLayerOpenSSLOracle{Oracle: o}
}

// NewXLayerOpenSSLOracle constructs an OKX X Layer profile oracle backed by OpenSSL 3.5+.
func NewXLayerOpenSSLOracle() (*XLayerOpenSSLOracle, error) {
	o, err := NewOpenSSLOracle()
	if err != nil {
		return nil, err
	}
	return o.XLayer(), nil
}

func (x *XLayerOpenSSLOracle) Name() string {
	return XLayerPrecompileName
}

func (x *XLayerOpenSSLOracle) RequiredGas(input []byte) uint64 {
	return RequiredGasXLayer(input)
}

// Run verifies input laid out as pk (32 B) || msg (32 B) || sig (7856 B) = 7,920 bytes exact in
// FIPS 205 pure mode with empty context. Matches OKX X Layer semantics: returns 32-byte uint256(1)
// on valid proof and 32-byte uint256(0) with nil error on any invalid signature, non-empty context,
// or wrong input length (zero-revert).
func (x *XLayerOpenSSLOracle) Run(input []byte) ([]byte, error) {
	if len(input) != XLayerInputLen {
		return False32Byte(), nil
	}
	pk := input[:SLHDSASha2128sPKLen]
	msg := input[SLHDSASha2128sPKLen : SLHDSASha2128sPKLen+XLayerMsgLen]
	sig := input[SLHDSASha2128sPKLen+XLayerMsgLen:]

	ok, err := x.Oracle.VerifyPure(pk, sig, msg, nil)
	if err != nil {
		return nil, err
	}
	if ok {
		return True32Byte(), nil
	}
	return False32Byte(), nil
}

func (o *OpenSSLOracle) Name() string {
	return PrecompileName
}

func (o *OpenSSLOracle) RequiredGas(input []byte) uint64 {
	return RequiredGas(input)
}

// Run verifies input laid out as pk (32 B) || sig (7856 B) || msg in FIPS 205 pure mode with empty context.
// Matches 0xPolygon/bor#2516 semantics: always returns 32 bytes (1 or 0) and nil error for valid
// inputs including len(input) == 7888 (0-byte message) as well as invalid/short inputs.
func (o *OpenSSLOracle) Run(input []byte) ([]byte, error) {
	if len(input) < SLHDSASha2128sInputPrefix {
		return False32Byte(), nil
	}
	pk := input[:SLHDSASha2128sPKLen]
	sig := input[SLHDSASha2128sPKLen:SLHDSASha2128sInputPrefix]
	msg := input[SLHDSASha2128sInputPrefix:]

	ok, err := o.VerifyPure(pk, sig, msg, nil)
	if err != nil {
		return nil, err
	}
	if ok {
		return True32Byte(), nil
	}
	return False32Byte(), nil
}

// VerifyPure verifies a FIPS 205 SLH-DSA-SHA2-128s pure-mode signature with optional context bytes.
// Only pre-OpenSSL framing bounds (32-byte SPKI pk and 255-byte FIPS 205 context cap) are checked
// in Go; signature length checks (including 7,855 B / 7,857 B) are delegated directly to OpenSSL.
func (o *OpenSSLOracle) VerifyPure(pk, sig, msg, ctx []byte) (bool, error) {
	if len(pk) != SLHDSASha2128sPKLen || len(ctx) > 255 {
		return false, nil
	}
	tmpDir, err := os.MkdirTemp("", "slh-bor-diff-*")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmpDir)

	spki := make([]byte, 0, len(slhDsaSha2128sSPKIPrefix)+len(pk))
	spki = append(spki, slhDsaSha2128sSPKIPrefix...)
	spki = append(spki, pk...)

	pubPath := filepath.Join(tmpDir, "pub.der")
	sigPath := filepath.Join(tmpDir, "sig.bin")
	if err := os.WriteFile(pubPath, spki, 0o600); err != nil {
		return false, err
	}
	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		return false, err
	}

	if len(msg) == 0 {
		return o.verifyEmptyMessageViaLibcrypto(pubPath, sigPath, ctx)
	}

	msgPath := filepath.Join(tmpDir, "msg.bin")
	if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
		return false, err
	}

	args := []string{
		"pkeyutl", "-verify", "-rawin",
		"-pubin", "-keyform", "DER", "-inkey", pubPath,
		"-in", msgPath, "-sigfile", sigPath,
	}
	if len(ctx) > 0 {
		args = append(args, "-pkeyopt", "hexcontext-string:"+hex.EncodeToString(ctx))
	}

	cmd := exec.Command(o.Binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()

	verdict := strings.TrimSpace(stdout.String())
	if err == nil && verdict == "Signature Verified Successfully" {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && verdict == "Signature Verification Failure" {
		errText := strings.TrimSpace(stderr.String())
		const mismatch = ":digital envelope routines:EVP_DigestVerify:provider signature failure:"
		if errText == "" || (strings.Contains(errText, mismatch) && !strings.Contains(errText, "\n")) {
			return false, nil
		}
	}
	return false, fmt.Errorf("openssl operational failure: err=%v stdout=%q stderr=%q", err, verdict, strings.TrimSpace(stderr.String()))
}

func (o *OpenSSLOracle) verifyEmptyMessageViaLibcrypto(pubPath, sigPath string, ctx []byte) (bool, error) {
	pythonBin := os.Getenv("PYTHON")
	if pythonBin == "" {
		pythonBin = "python3"
	}
	cmd := exec.Command(pythonBin, "-c", emptyMsgVerifyPy, o.Libcrypto, pubPath, sigPath, hex.EncodeToString(ctx))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	verdict := strings.TrimSpace(stdout.String())
	if err == nil && verdict == "VERIFIED" {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && verdict == "REJECTED" {
		return false, nil
	}
	return false, fmt.Errorf("libcrypto empty-message verify failure: err=%v stdout=%q stderr=%q", err, verdict, strings.TrimSpace(stderr.String()))
}

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		panic(err)
	}
	return b
}
