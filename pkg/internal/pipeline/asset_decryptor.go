// asset_decryptor.go — bounded static decryption of protected assets.
//
// The engine already locates the full decryption chain in smali
// (AssetManager.open → Cipher.init(SecretKeySpec) → Cipher.doFinal) and the
// asset itself, but "Recovery reached its configured resource limit" stopped
// there. This pass closes the gap:
//
//  1. Find the class that couples AssetManager.open + SecretKeySpec +
//     Cipher.doFinal (the dropper class).
//  2. Walk back from the SecretKeySpec call to the parameterless [B method
//     that builds the key (e.g. rbfzisce()).
//  3. Micro-evaluate that method with a whitelisted Dalvik interpreter:
//     pure constants/arrays/bit-ops/loops/arraycopy/StringBuilder/SHA-256.
//     Any Android-context call, unknown opcode or budget overrun aborts.
//  4. Decrypt the bounded CBC stream (IV = first 16 bytes) and verify padding.
//  5. Validate MDX1 framing or carve independently checksummed DEX images from
//     the plaintext; enqueue them for the normal recursive code analysis.
//
// Every stage is deterministic static math — no sandbox, no AI, no network.
package pipeline

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/logger"
)

const (
	decryptorStepsPerMethod    = 10000     // interpreter budget per method (raised for complex obfuscation)
	decryptorMaxDepth          = 8         // invoke recursion depth (deeper for nested calls)
	decryptorMaxAssetBytes     = 128 << 20 // 128 MB
	decryptorMaxEmulationBytes = 16 << 20  // 16 MB (more room for large key derivation)
)

// ─── entry point ─────────────────────────────────────────────────────────────

type decryptPlan struct {
	classPath string
	className string
	keyMethod string
	cipherMsg string
	assetName string
	key       []byte
	// xorKeys are first-layer obfuscation key candidates: many droppers XOR
	// the ciphertext bytes (after the IV cut) with a second derived array
	// before the AES stream. The probe validates which candidate is real.
	xorKeys     [][]byte
	xorFrom     []string
	xorFailures []string
}

// decryptProtectedAssets resolves the in-smali decryption chain, probe-checks
// the referenced assets, and returns fully decrypted payloads whose magic
// bytes identify them as nested code containers.
func (p *Pipeline) decryptProtectedAssets(root string) []embeddedCodePayload {
	var payloads []embeddedCodePayload
	plan, ok, planFailure, chainFound := p.resolveDecryptPlan()
	if !ok {
		// Record only failures of a genuinely recovered chain — plain APKs
		// without the crypto trio are the normal case, not a finding.
		if chainFound && planFailure != "" && p.codeRecoverySummary() != nil {
			p.recordCodeRecoveryIssue("payload decryptor", planFailure, false)
		}

		// No smali chain to evaluate: the key may live in native code (JNI
		// loaders keep it in lib/<abi>/*.so). The native fallback probes the
		// encrypted asset with key candidates harvested from those libraries.
		if p.codeRecoverySummary() != nil {
			if nativePayloads := p.tryNativeFallback(root); len(nativePayloads) > 0 {
				return nativePayloads
			}
		}
		return nil
	}
	logger.Debug("Static payload decryption plan", "key_method", plan.keyMethod, "cipher", plan.cipherMsg, "asset", plan.assetName)
	assetData, assetPath := readAssetFile(root, plan.assetName)
	resolvedName := strings.TrimPrefix(filepath.ToSlash(plan.assetName), "assets/")
	if assetData != nil {
		if rel, err := filepath.Rel(filepath.Join(root, "assets"), assetPath); err == nil {
			resolvedName = filepath.ToSlash(rel)
		}
	}
	if assetData == nil {
		// The asset name may be assembled at runtime from char arrays
		// (observed: ASSET_CHARS builds "pTRqQtzfQcD") — fall back to the
		// largest high-entropy extensionless asset the inventory recorded.
		var largest *types.HighEntropyAsset
		if p.result != nil && p.result.CodeRecovery != nil {
			for i := range p.result.CodeRecovery.HighEntropyAssets {
				asset := &p.result.CodeRecovery.HighEntropyAssets[i]
				if strings.HasPrefix(asset.Path, "assets/") && (largest == nil || asset.Size > largest.Size) {
					largest = asset
				}
			}
		}
		if largest != nil {
			if data, path := readAssetFile(root, largest.Path); data != nil {
				assetData, assetPath = data, path
				rel, _ := filepath.Rel(filepath.Join(root, "assets"), path)
				resolvedName = filepath.ToSlash(rel)
			}
		}
	}
	if assetData == nil {
		if p.codeRecoverySummary() != nil {
			note := fmt.Sprintf("payload decryptor: encrypted asset unavailable (resolved assetName=%q, size cap %d bytes)", plan.assetName, decryptorMaxAssetBytes)
			entries, _ := os.ReadDir(filepath.Join(root, "assets"))
			names := []string{}
			for i, e := range entries {
				if i >= 8 {
					break
				}
				names = append(names, e.Name())
			}
			note += " assets/ contains: " + strings.Join(names, ", ")
			p.recordCodeRecoveryIssue("assets/"+plan.assetName, note, false)
		}
		return nil
	}

	// Strategy 1: with the first-layer XOR key, strategy 2: plain AES.
	decrypted, innerKind := ([]byte)(nil), ""
	probeHex := ""
	for si := -1; si < len(plan.xorKeys) && decrypted == nil; si++ {
		var xorKey []byte
		source := "plain"
		if si >= 0 {
			xorKey = plan.xorKeys[si]
			source = "xor:" + plan.xorFrom[si]
		}
		decrypted, innerKind, probeHex = probeAndDecrypt(plan.key, plan.cipherMsg, assetData, xorKey)
		if decrypted == nil {
			cand := ""
			if si >= 0 {
				cand = fmt.Sprintf("%x", xorKey[:min(8, len(xorKey))])
			}
			logger.Debug("Static payload probe", "source", source, "key_prefix", cand, "result", probeHex)
		}
	}
	if decrypted == nil {
		if probeHex != "" && p.codeRecoverySummary() != nil {
			p.recordCodeRecoveryIssue("assets/"+plan.assetName,
				"payload decryptor: "+probeHex+" — magic mismatch", false)
		}

		// Fallback: smali-derived key didn't work, try native keys
		logger.Info("Smali-derived key failed, trying native key extraction", "asset", resolvedName)
		if assetData != nil && len(assetData) > 0 {
			nativePayloads := p.tryNativeKeyDecryption(root, "assets/"+resolvedName, assetData)
			if len(nativePayloads) > 0 {
				return nativePayloads
			}
		}
		return nil
	}

	source := "assets/" + resolvedName + " (AES-decrypted, key from " + plan.keyMethod + ")"
	algorithm := plan.cipherMsg + "; key from statically evaluated " + plan.keyMethod
	var issues []types.CodeRecoveryIssue
	payloads, issues = decryptedCodePayloads(decrypted, source, algorithm)
	for _, issue := range issues {
		p.recordCodeRecoveryIssue(issue.Source, issue.Reason, strings.Contains(issue.Reason, "budget"))
	}
	if len(payloads) == 0 {
		return nil
	}
	p.codeRecoverySummary().DecryptedPayloads++

	p.result.ArtifactFindings = append(p.result.ArtifactFindings, types.ArtifactFinding{
		Path:     "assets/" + resolvedName,
		Severity: types.SeverityHigh,
		Reason:   fmt.Sprintf("Decrypted embedded payload (%s, key from %s): inner %s of %d bytes", plan.cipherMsg, plan.keyMethod, innerKind, len(decrypted)),
		Payload:  fmt.Sprintf("magic=%s size=%d sha256=%x", innerKind, len(decrypted), sha256.Sum256(decrypted)),
		Stages: []string{
			"engine: static payload decryption (bounded micro-emulation)",
			// resolvedName is the asset actually decrypted (the entropy
			// fallback replaces the runtime-built smali name); the target
			// stage remaps the report location, so it must match Path.
			"target: assets/" + resolvedName,
		},
	})
	_ = plan.classPath
	_ = plan.className
	return payloads
}

// tryNativeFallback covers loaders whose key never appears in smali: it probes
// the likely payload assets with key candidates harvested from the native
// libraries (see native_key_extractor.go). Asset names are often built at
// runtime, so the usual loader file names are tried before the largest opaque
// asset the inventory recorded.
func (p *Pipeline) tryNativeFallback(root string) []embeddedCodePayload {
	probed := make(map[string]bool)
	tryAsset := func(name string) []embeddedCodePayload {
		assetData, assetPath := readAssetFile(root, name)
		if len(assetData) <= 1024 || probed[assetPath] {
			return nil
		}
		probed[assetPath] = true
		reportPath := name
		// The extractor may rename duplicate entries, so report the file
		// that was actually read.
		if rel, err := filepath.Rel(filepath.Join(root, "assets"), assetPath); err == nil {
			reportPath = "assets/" + filepath.ToSlash(rel)
		}
		return p.tryNativeKeyDecryption(root, reportPath, assetData)
	}
	for _, name := range []string{"data/config.bin", "config.bin", "payload.bin", "data.bin"} {
		if payloads := tryAsset(name); len(payloads) > 0 {
			return payloads
		}
	}

	var largest *types.HighEntropyAsset
	for i := range p.codeRecoverySummary().HighEntropyAssets {
		asset := &p.result.CodeRecovery.HighEntropyAssets[i]
		if strings.HasPrefix(asset.Path, "assets/") && (largest == nil || asset.Size > largest.Size) {
			largest = asset
		}
	}
	if largest == nil {
		return nil
	}
	return tryAsset(largest.Path)
}

// resolveDecryptPlan locates the dropper class and walks back from its
// SecretKeySpec call to the key-derivation method.
func (p *Pipeline) resolveDecryptPlan() (decryptPlan, bool, string, bool) {
	for _, path := range sortedFilePaths(p.result) {
		file := p.result.Files[path]
		if file == nil || file.SmaliClass == nil {
			continue
		}
		class := file.SmaliClass
		hasOpen, hasSpec, hasDoFinal := false, false, false
		for mi := range class.Methods {
			for _, call := range class.Methods[mi].Invokes {
				switch serviceClassDescriptor(call.Class) + "." + call.Method {
				case "android/content/res/AssetManager.open":
					hasOpen = true
				case "javax/crypto/spec/SecretKeySpec.<init>":
					hasSpec = true
				case "javax/crypto/Cipher.doFinal":
					hasDoFinal = true
				}
			}
		}
		if !hasOpen || !hasSpec || !hasDoFinal {
			continue
		}
		return buildDecryptPlan(path, class)
	}
	return decryptPlan{}, false, "", false
}

func buildDecryptPlan(classPath string, class *types.SmaliClass) (decryptPlan, bool, string, bool) {
	plan := decryptPlan{classPath: classPath, className: class.Name, cipherMsg: "AES/CBC/PKCS5Padding"}
	// Class-wide collection: the open call, the SecretKeySpec slice and the
	// cipher mode may sit in different methods of the same class.
	for mi := range class.Methods {
		m := &class.Methods[mi]
		for li, line := range m.Body {
			trimmed := strings.TrimSpace(line)
			switch {
			case plan.assetName == "" && strings.Contains(trimmed, "AssetManager;->open"):
				if call, ok := parseCryptoInvoke(trimmed); ok && len(call.registers) >= 2 {
					plan.assetName = decryptorStringArgument(class, m.Body, li, call.registers[1])
				}
			case strings.Contains(trimmed, "SecretKeySpec;-><init>("):
				if call, ok := parseCryptoInvoke(trimmed); ok && len(call.registers) >= 2 {
					_, producer, _ := decryptorRegisterProducer(m.Body, li, call.registers[1])
					if name, ok := backwardKeyMethod(m.Body, li, call.registers[1]); ok && plan.keyMethod == "" && serviceClassDescriptor(producer.classDesc) == serviceClassDescriptor(class.Name) {
						plan.keyMethod = name
					}
				}
			case strings.Contains(trimmed, "Cipher;->getInstance"):
				if mode := nearestConstStringBefore(m.Body, li, 6); strings.Contains(mode, "/") {
					plan.cipherMsg = mode
				}
			}
		}
	}
	// First-layer XOR key candidates: any other small parameterless [B
	// method in the same class (the probe validates which combination works).
	if plan.keyMethod != "" {
		for mi := range class.Methods {
			m := &class.Methods[mi]
			if m.Name == plan.keyMethod || m.Name == "<clinit>" || len(m.Body) > 120 {
				continue
			}
			returnsBytes := strings.Contains(strings.Join(m.Body, " "), "return-object")
			if !returnsBytes {
				continue
			}
			value, err := evaluateSmaliMethod(class, m.Name, 1)
			if err != nil {
				if len(plan.xorFailures) < 16 && !strings.HasPrefix(m.Name, "$r8$lambda$") {
					plan.xorFailures = append(plan.xorFailures, fmt.Sprintf("%s(body=%d): %v", m.Name, len(m.Body), err))
				}
				continue
			}
			if b, ok := value.([]byte); ok && len(b) > 0 && len(b) <= 32 && len(plan.xorKeys) < 32 {
				plan.xorKeys = append(plan.xorKeys, b)
				plan.xorFrom = append(plan.xorFrom, m.Name)
			} else if len(plan.xorFailures) < 16 && !strings.HasPrefix(m.Name, "$r8$lambda$") {
				plan.xorFailures = append(plan.xorFailures, fmt.Sprintf("%s: non-bytes (%T)", m.Name, value))
			}
		}
	}
	if plan.assetName == "" || plan.keyMethod == "" {
		diag := fmt.Sprintf("decrypt chain incomplete: assetName=%q keyMethod=%q methods=%d", plan.assetName, plan.keyMethod, len(class.Methods))
		for mi := range class.Methods {
			m := &class.Methods[mi]
			for _, line := range m.Body {
				if strings.Contains(line, "AssetManager;->open") {
					consts := []string{}
					for _, sc := range m.StringConsts {
						consts = append(consts, sc.Value)
					}
					diag += fmt.Sprintf(" [open method %q bodyLines=%d consts=%q]", m.Name, len(m.Body), consts[:minInt(6, len(consts))])
					break
				}
			}
		}
		return plan, false, diag, true
	}
	key, err := evaluateSmaliMethod(class, plan.keyMethod, 0)
	if err != nil {
		return plan, false, fmt.Sprintf("key method %s evaluation failed: %v", plan.keyMethod, err), true
	}
	keyBytes, ok := key.([]byte)
	if !ok || (len(keyBytes) != 16 && len(keyBytes) != 24 && len(keyBytes) != 32) {
		return plan, false, fmt.Sprintf("key method %s returned %T (expected a 16/24/32-byte key)", plan.keyMethod, key), true
	}
	plan.key = keyBytes
	return plan, true, "", true
}

// nearestConstStringBefore returns the const-string value on the closest
// preceding line within the lookback window.
func nearestConstStringBefore(body []string, index, lookback int) string {
	for i := index - 1; i >= 0 && i >= index-lookback; i-- {
		if value, ok := parseConstStringLineDecryptor(body[i]); ok {
			return value
		}
	}
	return ""
}

func parseConstStringLineDecryptor(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "const-string") {
		return "", false
	}
	start := strings.IndexByte(trimmed, '"')
	end := strings.LastIndexByte(trimmed, '"')
	if start < 0 || end <= start {
		return "", false
	}
	return trimmed[start+1 : end], true
}

func firstInvokeRegister(line string) string {
	open := strings.IndexByte(line, '{')
	closeIdx := strings.IndexByte(line, '}')
	if open < 0 || closeIdx <= open {
		return ""
	}
	regs := strings.Split(strings.TrimSpace(line[open+1:closeIdx]), ",")
	if len(regs) == 0 {
		return ""
	}
	return strings.TrimSpace(regs[0])
}

// backwardKeyMethod finds the parameterless [B-producing invoke whose result
// register feeds keyReg at or before line index.
func backwardKeyMethod(body []string, index int, keyReg string) (string, bool) {
	_, call, ok := decryptorRegisterProducer(body, index, keyReg)
	if ok && decryptorParameterlessCall(call) && strings.HasSuffix(call.raw, "()[B") {
		return call.method, true
	}
	return "", false
}

// readAssetFile reads a bounded asset straight from the extraction directory.
func readAssetFile(root, name string) ([]byte, string) {
	name = strings.TrimPrefix(filepath.ToSlash(name), "assets/")
	if root == "" || name == "" || filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		return nil, ""
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || strings.Contains(part, "\\") || strings.Contains(part, ":") {
			return nil, ""
		}
	}
	assetRoot, err := os.OpenRoot(filepath.Join(root, "assets"))
	if err != nil {
		return nil, ""
	}
	defer assetRoot.Close()
	// The extractor may have renamed the entry during decoy/dup handling
	// ("<stem>_dupN.ext") — prefer the exact path, then a suffixed copy
	// in that same asset subdirectory. os.Root prevents parent-symlink escape.
	names := []string{filepath.FromSlash(name)}
	parent, err := assetRoot.Open(filepath.Dir(filepath.FromSlash(name)))
	if err == nil {
		entries, readErr := parent.ReadDir(-1)
		_ = parent.Close()
		if readErr == nil {
			base := filepath.Base(name)
			ext := filepath.Ext(base)
			prefix := strings.TrimSuffix(base, ext) + "_dup"
			for _, entry := range entries {
				if !entry.IsDir() && strings.HasPrefix(entry.Name(), prefix) && strings.HasSuffix(entry.Name(), ext) {
					index := strings.TrimSuffix(strings.TrimPrefix(entry.Name(), prefix), ext)
					if n, err := strconv.Atoi(index); err == nil && n > 0 {
						names = append(names, filepath.Join(filepath.Dir(filepath.FromSlash(name)), entry.Name()))
					}
				}
			}
		}
	}
	sort.Strings(names[1:])
	for i, candidate := range names {
		file, openErr := assetRoot.Open(candidate)
		if openErr != nil {
			continue
		}
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() || info.Size() > decryptorMaxAssetBytes {
			_ = file.Close()
			if i == 0 {
				return nil, "" // an existing canonical asset must not be shadowed
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(file, decryptorMaxAssetBytes+1))
		_ = file.Close()
		if readErr == nil && len(data) <= decryptorMaxAssetBytes {
			return data, filepath.Join(root, "assets", candidate)
		}
	}
	return nil, ""
}

// ─── probe & full decryption ─────────────────────────────────────────────────

// cbcHeaderSizes lists the leading header lengths that leave data aligned to
// the AES block size, shortest first. 0 is the IV-first layout. Loaders
// prefix the IV with a header (magic, version, plaintext length), so for the
// ciphertext after the IV to end on a block boundary the header must satisfy
// header ≡ len(data) (mod 16); observed: an 8-byte header before the IV in
// assets/config.db of a banking dropper.
func cbcHeaderSizes(n int) []int {
	if n <= 2*aes.BlockSize {
		return nil
	}
	rem := n % aes.BlockSize
	sizes := make([]int, 0, 3)
	for header := rem; header <= rem+2*aes.BlockSize && n-header >= 2*aes.BlockSize; header += aes.BlockSize {
		sizes = append(sizes, header)
	}
	return sizes
}

// cbcFirstBlockMagics are the leading bytes of the containers
// decryptedContainerKind validates at offset 0. Decrypting one block and
// matching them screens a key candidate at a tiny fraction of the cost of a
// full-asset decrypt, which keeps pairwise key search affordable.
var cbcFirstBlockMagics = [][]byte{[]byte("PK\x03\x04"), []byte("dex\n"), []byte("\x7fELF"), []byte("MDX1")}

// cbcMagicAt reports whether a container magic starts within the first
// decrypted blocks, behind a header of at most 12 bytes (a length or type
// word before the container is common).
func cbcMagicAt(plain []byte) bool {
	for _, magic := range cbcFirstBlockMagics {
		for off := 0; off <= 12 && off+len(magic) <= len(plain); off++ {
			if bytes.HasPrefix(plain[off:], magic) {
				return true
			}
		}
	}
	return false
}

// cbcScreen decrypts only the first two blocks under every admissible header
// layout and reports whether a container magic appears. A miss rules the key
// out; a hit still goes through probeAndDecrypt for full validation.
func cbcScreen(block cipher.Block, data []byte, xorKey []byte) bool {
	for _, header := range cbcHeaderSizes(len(data)) {
		iv := data[header : header+aes.BlockSize]
		ciphertext := data[header+aes.BlockSize:]
		n := min(len(ciphertext), 2*aes.BlockSize)
		plain := make([]byte, n)
		copy(plain, ciphertext[:n])
		if len(xorKey) > 0 {
			for i := range plain {
				plain[i] ^= xorKey[(i+header+aes.BlockSize)%len(xorKey)]
			}
		}
		prev := iv
		for off := 0; off < n; off += aes.BlockSize {
			block.Decrypt(plain[off:off+aes.BlockSize], plain[off:off+aes.BlockSize])
			for i := 0; i < aes.BlockSize; i++ {
				plain[off+i] ^= prev[i]
			}
			prev = ciphertext[off : off+aes.BlockSize]
		}
		if cbcMagicAt(plain) {
			return true
		}
	}
	return false
}

// probeAndDecrypt only accepts block-aligned CBC streams with the declared
// padding, followed by independent executable-image validation. The IV may
// sit behind a header (see cbcHeaderSizes); every admissible layout is tried.
// The whole bounded plaintext is searched, including containers whose DEX
// starts after a custom header or beyond the old 4 KiB probe window.
func probeAndDecrypt(key []byte, mode string, data []byte, xorKey []byte) ([]byte, string, string) {
	headers := cbcHeaderSizes(len(data))
	if len(headers) == 0 || len(data) > decryptorMaxAssetBytes {
		return nil, "", "invalid CBC ciphertext length or asset byte budget exceeded"
	}
	switch mode {
	case "AES/CBC/PKCS5Padding", "AES/CBC/PKCS7Padding", "AES/CBC/NoPadding":
	default:
		return nil, "", "unsupported static cipher mode"
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", "invalid AES key length"
	}
	// A wrong header guess only corrupts the first plaintext block (CBC), so
	// carving can still validate a container behind that garbage. Such a
	// result is kept as a fallback; a container that starts at offset 0 under
	// another header is the real layout and wins.
	var fallbackPlain []byte
	var fallbackKind string
	for _, header := range headers {
		iv := data[header : header+aes.BlockSize]
		ciphertext := data[header+aes.BlockSize:]
		if len(xorKey) > 0 {
			ciphertext = append([]byte(nil), ciphertext...)
			for i := range ciphertext {
				ciphertext[i] ^= xorKey[(i+header+aes.BlockSize)%len(xorKey)]
			}
		}
		plain := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
		if mode != "AES/CBC/NoPadding" {
			padding := int(plain[len(plain)-1])
			if padding < 1 || padding > aes.BlockSize || padding > len(plain) {
				continue
			}
			valid := true
			for _, value := range plain[len(plain)-padding:] {
				if int(value) != padding {
					valid = false
					break
				}
			}
			if !valid {
				continue
			}
			plain = plain[:len(plain)-padding]
		}
		kind := decryptedContainerKind(plain)
		if kind == "" {
			continue
		}
		for _, magic := range cbcFirstBlockMagics {
			if bytes.HasPrefix(plain, magic) {
				return plain, kind, ""
			}
		}
		if fallbackPlain == nil {
			fallbackPlain, fallbackKind = plain, kind
		}
	}
	if fallbackPlain != nil {
		return fallbackPlain, fallbackKind, ""
	}
	return nil, "", "plaintext contains no independently validated executable container"
}

// ─── bounded micro-emulator over the smali IR ────────────────────────────────

type emuState struct {
	regs    map[string]any
	statics map[string]any
	steps   int
	depth   int
	budget  *decryptorEmulationBudget
}

type decryptorEmulationBudget struct{ bytes, steps int }

func (b *decryptorEmulationBudget) allocate(size int) error {
	if size < 0 || size > decryptorMaxEmulationBytes-b.bytes {
		return fmt.Errorf("emulation allocation budget exceeded")
	}
	b.bytes += size
	return nil
}

type smaliArrayDataBlock struct {
	width  int
	values []uint64
}

// evaluateSmaliMethod runs one method of the class through the whitelisted
// interpreter and returns its return value ([]byte expected for key builders).
func evaluateSmaliMethod(class *types.SmaliClass, name string, depth int) (any, error) {
	return evaluateSmaliMethodBudget(class, name, depth, &decryptorEmulationBudget{})
}

func evaluateSmaliMethodBudget(class *types.SmaliClass, name string, depth int, budget *decryptorEmulationBudget) (any, error) {
	if depth > decryptorMaxDepth {
		return nil, fmt.Errorf("emulation depth budget exceeded")
	}
	var target *types.SmaliMethod
	for mi := range class.Methods {
		if class.Methods[mi].Name == name {
			target = &class.Methods[mi]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("method %s not found", name)
	}
	state := &emuState{regs: map[string]any{}, statics: map[string]any{}, depth: depth, budget: budget}
	// Statics come from <clinit> (sput of fill-array-data blocks) — run it
	// first so sget sees the constant key material.
	if name != "<clinit>" {
		for mi := range class.Methods {
			if class.Methods[mi].Name == "<clinit>" {
				if err := emulateMethodBody(class, state, &class.Methods[mi]); err != nil {
					return nil, fmt.Errorf("clinit: %w", err)
				}
				break
			}
		}
		state.regs = map[string]any{}
	}
	if err := emulateMethodBody(class, state, target); err != nil {
		return nil, err
	}
	return state.regs["__return"], nil
}

// emulateMethodBody interprets the whitelisted instruction subset. Registers
// are addressed by their smali names (v0, p0…), values are int64/[]byte/string.
func emulateMethodBody(class *types.SmaliClass, state *emuState, method *types.SmaliMethod) error {
	if state.budget == nil {
		state.budget = &decryptorEmulationBudget{}
	}
	blocks, err := collectArrayDataBlocks(method.Body, state.budget)
	if err != nil {
		return err
	}
	labels := map[string]int{}
	for i, line := range method.Body {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, ":") && !strings.HasPrefix(trimmed, ":try") && !strings.HasPrefix(trimmed, ":catch") {
			if len(labels) >= embeddedCodeMaxChunks {
				return fmt.Errorf("emulation label budget exceeded")
			}
			labels[trimmed] = i
		}
	}

	jump := func(label string) (int, bool) {
		idx, ok := labels[label]
		if !ok {
			return 0, false
		}
		return idx, true
	}

	for i := 0; i < len(method.Body); i++ {
		state.steps++
		state.budget.steps++
		if state.steps > decryptorStepsPerMethod || state.budget.steps > decryptorStepsPerMethod*8 {
			return fmt.Errorf("emulation step budget exceeded")
		}
		trimmed := strings.TrimSpace(method.Body[i])
		if strings.HasPrefix(trimmed, ".array-data") {
			for i < len(method.Body) && !strings.HasPrefix(strings.TrimSpace(method.Body[i]), ".end array-data") {
				i++
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, ".") ||
			strings.HasPrefix(trimmed, ":") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		op := fields[0]
		args := make([]string, 0, len(fields)-1)
		for _, token := range fields[1:] {
			// smali separates operands with commas: "v1," — strip them so
			// register and label keys stay consistent across line shapes.
			args = append(args, strings.TrimSuffix(token, ","))
		}

		switch {
		case op == "const/4" || op == "const/16" || op == "const" || op == "const/high16":
			if len(args) >= 2 {
				state.regs[args[0]] = parseNumeric(args[1])
			}
		case op == "const-string" || op == "const-string/jumbo":
			if len(args) >= 2 {
				if v, ok := parseConstStringLineDecryptor(trimmed); ok {
					if err := state.budget.allocate(len(v)); err != nil {
						return err
					}
					state.regs[args[0]] = v
				}
			}
		case op == "new-instance":
			if len(args) >= 1 {
				state.regs[args[0]] = ""
			}
		case op == "new-array":
			if len(args) >= 3 {
				size := asInt(state.regs[args[1]])
				if size < 0 || size > 1<<20 {
					return fmt.Errorf("new-array size out of budget")
				}
				switch args[2] {
				case "[B":
					if err := state.budget.allocate(int(size)); err != nil {
						return err
					}
					state.regs[args[0]] = make([]byte, size)
				case "[C":
					if err := state.budget.allocate(int(size) * 2); err != nil {
						return err
					}
					state.regs[args[0]] = make([]uint16, size)
				default:
					return fmt.Errorf("array type outside whitelist: %s", args[2])
				}
			}
		case op == "fill-array-data":
			if len(args) >= 2 {
				label := strings.TrimSpace(args[1])
				if block, ok := blocks[label]; ok {
					switch dst := state.regs[args[0]].(type) {
					case []byte:
						data, valid := block.([]byte)
						if !valid || len(data) > len(dst) {
							return fmt.Errorf("invalid byte array payload")
						}
						copy(dst, data)
					case []uint16:
						data, valid := block.([]uint16)
						if !valid || len(data) > len(dst) {
							return fmt.Errorf("invalid char array payload")
						}
						copy(dst, data)
					default:
						return fmt.Errorf("fill-array-data without supported array")
					}
				} else {
					return fmt.Errorf("missing or invalid array payload %s", label)
				}
			}
		case op == "sget-object" || op == "sget":
			if len(args) >= 2 {
				state.regs[args[0]] = state.statics[args[1]]
			}
		case op == "sput-object" || op == "sput":
			if len(args) >= 2 {
				state.statics[args[1]] = state.regs[args[0]]
			}
		case op == "array-length":
			if len(args) >= 2 {
				if arr, ok := state.regs[args[1]].([]byte); ok {
					state.regs[args[0]] = int64(len(arr))
				} else if arr, ok := state.regs[args[1]].([]uint16); ok {
					state.regs[args[0]] = int64(len(arr))
				} else {
					return fmt.Errorf("array-length of unknown value")
				}
			}
		case op == "aget-byte":
			if len(args) >= 3 {
				arr, _ := state.regs[args[1]].([]byte)
				idx := asInt(state.regs[args[2]])
				if idx >= 0 && int(idx) < len(arr) {
					state.regs[args[0]] = int64(int8(arr[idx]))
				} else {
					return fmt.Errorf("aget out of range")
				}
			}
		case op == "aput-byte":
			if len(args) >= 3 {
				arr, _ := state.regs[args[1]].([]byte)
				idx := asInt(state.regs[args[2]])
				if idx >= 0 && int(idx) < len(arr) {
					arr[idx] = byte(asInt(state.regs[args[0]]))
				} else {
					return fmt.Errorf("aput out of range")
				}
			}
		case op == "xor-int/2addr", op == "and-int/2addr", op == "add-int/2addr",
			op == "sub-int/2addr", op == "shl-int/2addr", op == "shr-int/2addr":
			if len(args) >= 2 {
				a := asInt(state.regs[args[0]])
				b := asInt(state.regs[args[1]])
				switch op {
				case "xor-int/2addr":
					a ^= b
				case "and-int/2addr":
					a &= b
				case "add-int/2addr":
					a += b
				case "sub-int/2addr":
					a -= b
				case "shl-int/2addr":
					a <<= uint(b)
				case "shr-int/2addr":
					a >>= uint(b)
				}
				state.regs[args[0]] = a
			}
		case op == "add-int/lit8", op == "add-int/lit16":
			if len(args) >= 3 {
				state.regs[args[0]] = asInt(state.regs[args[1]]) + parseNumeric(args[2])
			}
		case op == "xor-int", op == "and-int", op == "or-int", op == "add-int", op == "sub-int":
			if len(args) >= 3 {
				a, b := int32(asInt(state.regs[args[1]])), int32(asInt(state.regs[args[2]]))
				switch op {
				case "xor-int":
					a ^= b
				case "and-int":
					a &= b
				case "or-int":
					a |= b
				case "add-int":
					a += b
				case "sub-int":
					a -= b
				}
				state.regs[args[0]] = int64(a)
			}
		case op == "int-to-byte":
			if len(args) >= 2 {
				state.regs[args[0]] = int64(int8(asInt(state.regs[args[1]])))
			}
		case op == "int-to-char":
			if len(args) >= 2 {
				state.regs[args[0]] = int64(uint16(asInt(state.regs[args[1]])))
			}
		case op == "move" || op == "move-object" || op == "move-object/from16" || op == "move-object/16":
			if len(args) >= 2 {
				state.regs[args[0]] = state.regs[args[1]]
			}
		case op == "move-result-object" || op == "move-result":
			// consumed by the invoke handling via regs["__result"]
			if len(args) == 0 {
				return fmt.Errorf("malformed move-result")
			}
			state.regs[args[0]] = state.regs["__result"]
		case op == "invoke-static" || op == "invoke-static/range" ||
			op == "invoke-virtual" || op == "invoke-direct" || op == "invoke-direct/range" || op == "invoke-virtual/range":
			result, err := runInvoke(class, state, trimmed, op)
			if err != nil {
				return err
			}
			state.regs["__result"] = result
		case op == "if-ge" || op == "if-gt" || op == "if-le" || op == "if-lt" || op == "if-eq" || op == "if-ne":
			if len(args) >= 3 {
				a, b := asInt(state.regs[args[0]]), asInt(state.regs[args[1]])
				cond := false
				switch op {
				case "if-ge":
					cond = a >= b
				case "if-gt":
					cond = a > b
				case "if-le":
					cond = a <= b
				case "if-lt":
					cond = a < b
				case "if-eq":
					cond = a == b
				case "if-ne":
					cond = a != b
				}
				if cond {
					if idx, ok := jump(args[2]); ok {
						i = idx // loop continues after idx++ from the for header
						continue
					}
					return fmt.Errorf("unknown jump label %s", args[2])
				}
			}
		case op == "goto" || op == "goto/16" || op == "goto/32":
			if len(args) >= 1 {
				if idx, ok := jump(args[0]); ok {
					i = idx
					continue
				}
				return fmt.Errorf("unknown jump label %s", args[0])
			}
		case op == "return-object" || op == "return":
			if len(args) >= 1 {
				state.regs["__return"] = state.regs[args[0]]
			}
			return nil
		case op == "return-void":
			return nil
		case op == "nop":
			// nothing
		default:
			return fmt.Errorf("non-whitelisted opcode %q — aborting emulation", op)
		}
	}
	return nil
}

// runInvoke executes the whitelisted call subset: same-class pure methods
// (recursive, budgeted), StringBuilder, String.getBytes, MessageDigest and
// System.arraycopy. Everything else aborts emulation.
func runInvoke(class *types.SmaliClass, state *emuState, line, op string) (any, error) {
	open := strings.IndexByte(line, '{')
	closeIdx := strings.IndexByte(line, '}')
	arrow := strings.Index(line, "->")
	if open < 0 || closeIdx <= open || arrow < 0 {
		return nil, fmt.Errorf("malformed invoke")
	}
	regs := expandRegisterRange(line[open+1 : closeIdx])
	// The invoke target is "L<class>;-><method>(" — the class descriptor
	// sits before the arrow, the method name after it.
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[closeIdx+1:]), ","))
	arrow2 := strings.Index(rest, "->")
	if arrow2 < 0 {
		return nil, fmt.Errorf("malformed invoke without -> : %s", strings.TrimSpace(line))
	}
	clsRaw := strings.TrimSpace(rest[:arrow2])
	methodPart := rest[arrow2+2:]
	paren := strings.IndexByte(methodPart, '(')
	if paren < 0 {
		return nil, fmt.Errorf("malformed invoke without ( : %s", strings.TrimSpace(line))
	}
	cls := strings.TrimSuffix(strings.TrimPrefix(clsRaw, "L"), ";")
	method := methodPart[:paren]

	get := func(idx int) any {
		if idx < len(regs) {
			return state.regs[regs[idx]]
		}
		return nil
	}

	if serviceClassDescriptor(cls) == serviceClassDescriptor(class.Name) {
		call, _ := parseCryptoInvoke(line)
		if !decryptorParameterlessCall(call) || !strings.HasPrefix(methodPart[paren:], "()") {
			return nil, fmt.Errorf("only parameterless static sample methods are supported")
		}
		if state.depth+1 > decryptorMaxDepth {
			return nil, fmt.Errorf("emulation recursion budget exceeded")
		}
		value, err := evaluateSmaliMethodBudget(class, method, state.depth+1, state.budget)
		if err != nil {
			return nil, err
		}
		return value, nil
	}
	switch cls {
	case "java/lang/StringBuilder":
		switch method {
		case "<init>":
			return "", nil
		case "append":
			// registers: {receiver, appendedValue} — receiver first.
			a, b := asString(get(0)), asString(get(1))
			if err := state.budget.allocate(len(a) + len(b)); err != nil {
				return nil, err
			}
			return a + b, nil
		case "toString":
			return asString(get(0)), nil
		}
	case "java/lang/String":
		if method == "<init>" && methodPart[paren:] == "([C)V" && len(regs) == 2 {
			chars, ok := get(1).([]uint16)
			if !ok {
				return nil, fmt.Errorf("String constructor needs a concrete char array")
			}
			if err := state.budget.allocate(len(chars) * 4); err != nil {
				return nil, err
			}
			state.regs[regs[0]] = string(utf16.Decode(chars))
			return nil, nil
		}
		if method == "getBytes" {
			value := asString(get(0))
			if err := state.budget.allocate(len(value)); err != nil {
				return nil, err
			}
			return []byte(value), nil
		}
	case "java/security/MessageDigest":
		switch method {
		case "getInstance":
			if !strings.EqualFold(asString(get(0)), "SHA-256") {
				return nil, fmt.Errorf("digest algorithm %q is outside the whitelist", asString(get(0)))
			}
			return []byte{}, nil
		case "update":
			previous, next := asBytes(state.regs["__digest"]), asBytes(get(1))
			if err := state.budget.allocate(len(previous) + len(next)); err != nil {
				return nil, err
			}
			state.regs["__digest"] = append(previous, next...)
			return nil, nil
		case "digest":
			sum := sha256.Sum256(asBytes(state.regs["__digest"]))
			return sum[:], nil
		}
	case "java/lang/System":
		if method == "arraycopy" && len(regs) >= 5 {
			src := asBytes(get(0))
			srcOff := asInt(state.regs[regs[1]])
			dst := asBytes(state.regs[regs[2]])
			dstOff := asInt(state.regs[regs[3]])
			length := asInt(state.regs[regs[4]])
			if srcOff < 0 || dstOff < 0 || length < 0 ||
				srcOff+length > int64(len(src)) || dstOff+length > int64(len(dst)) {
				return nil, fmt.Errorf("arraycopy out of range")
			}
			copy(dst[dstOff:dstOff+length], src[srcOff:srcOff+length])
			state.regs[regs[2]] = dst
			return nil, nil
		}
	}
	return nil, fmt.Errorf("non-whitelisted invoke %s.%s — aborting emulation", cls, method)
}

// collectArrayDataBlocks maps ":label" → decoded array payload.
func collectArrayDataBlocks(body []string, budget *decryptorEmulationBudget) (map[string]any, error) {
	blocks := map[string]any{}
	label := ""
	width := 0
	var values []uint64
	inBlock := false
	valid := false
	for _, line := range body {
		trimmed := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if strings.HasPrefix(trimmed, ":") && !strings.HasPrefix(trimmed, ":try") && !strings.HasPrefix(trimmed, ":catch") && !inBlock {
			label = trimmed
			continue
		}
		if strings.HasPrefix(trimmed, ".array-data") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				width, _ = strconv.Atoi(fields[1])
			}
			values = nil
			inBlock = true
			valid = width == 1 || width == 2
			continue
		}
		if inBlock {
			if strings.HasPrefix(trimmed, ".end array-data") {
				if valid && label != "" {
					if len(blocks) >= embeddedCodeMaxChunks {
						return nil, fmt.Errorf("emulation array-block budget exceeded")
					}
					if err := budget.allocate(len(values) * width); err != nil {
						return nil, err
					}
					blocks[label] = blockValue(width, values)
				}
				inBlock = false
				continue
			}
			if trimmed == "" {
				continue
			}
			value, err := strconv.ParseInt(strings.TrimRight(trimmed, "tTsSlL"), 0, 64)
			if err != nil || len(values) >= 1<<20 ||
				(width == 1 && (value < -128 || value > 255)) ||
				(width == 2 && (value < -32768 || value > 65535)) {
				valid = false
				continue
			}
			values = append(values, uint64(value))
			if err := budget.allocate(8); err != nil {
				return nil, err
			}
		}
	}
	return blocks, nil
}

func blockValue(width int, values []uint64) any {
	switch width {
	case 1:
		arr := make([]byte, len(values))
		for i, v := range values {
			arr[i] = byte(v)
		}
		return arr
	case 2:
		arr := make([]uint16, len(values))
		for i, v := range values {
			arr[i] = uint16(v)
		}
		return arr
	}
	return values
}

// ─── value helpers ───────────────────────────────────────────────────────────

func asInt(v any) int64 {
	switch value := v.(type) {
	case int64:
		return value
	case int:
		return int64(value)
	case []byte:
		if len(value) > 0 {
			return int64(int8(value[0]))
		}
	case string:
		return 0
	}
	return 0
}

func asString(v any) string {
	switch value := v.(type) {
	case string:
		return value
	case []byte:
		return string(value)
	case int64:
		return strconv.FormatInt(value, 10)
	}
	return fmt.Sprintf("%v", v)
}

func asBytes(v any) []byte {
	switch value := v.(type) {
	case []byte:
		return value
	case string:
		return []byte(value)
	}
	return nil
}

func parseNumeric(token string) int64 {
	token = strings.TrimPrefix(token, "+")
	neg := false
	if strings.HasPrefix(token, "-") {
		neg = true
		token = token[1:]
	}
	var base int
	switch {
	case strings.HasPrefix(token, "0x"), strings.HasPrefix(token, "-0x"):
		base = 16
		token = strings.TrimPrefix(token, "-0x")
		token = strings.TrimPrefix(token, "0x")
	case strings.HasSuffix(token, "s"):
		base, token = 10, strings.TrimSuffix(token, "s")
	default:
		base = 10
	}
	value, err := strconv.ParseInt(token, base, 64)
	if err != nil {
		return 0
	}
	if neg {
		value = -value
	}
	return value
}

// findNestedAPKs scans a decrypted container for nested .apk entries — the
// dropper pattern wraps the real payload in a plain zip around base.apk.
func findNestedAPKs(data []byte, maxBytes int64) []embeddedCodePayload {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []embeddedCodePayload
	for _, file := range archive.File {
		if file.FileInfo().IsDir() {
			continue
		}
		name := strings.ReplaceAll(file.Name, "\\", "/")
		if !strings.HasSuffix(strings.ToLower(name), ".apk") {
			continue
		}
		if file.UncompressedSize64 > uint64(maxBytes) || file.UncompressedSize64 < 1024 {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(rc, maxBytes))
		rc.Close()
		if err != nil || len(body) < 1024 {
			continue
		}
		out = append(out, embeddedCodePayload{kind: "apk", data: body, source: name, decrypted: true})
	}
	return out
}
