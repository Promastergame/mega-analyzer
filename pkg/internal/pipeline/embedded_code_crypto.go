package pipeline

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type embeddedAESMaterial struct {
	key, iv        []byte
	source, method string
}
type embeddedCryptoValue struct {
	kind, text string
	data       []byte
	number     int64
	digest     *[]byte
}

// Evaluate only explicit constant conversions and SHA-256/AES parameter
// construction. Android contexts, file reads, JNI and sample methods are never
// invoked. Recovered executable images require independent format validation.
func embeddedAESParameters(unit embeddedCodeClass) []embeddedAESMaterial {
	var materials []embeddedAESMaterial
	for mi := range unit.class.Methods {
		method := &unit.class.Methods[mi]
		body := strings.Join(method.Body, "\n")
		if !strings.Contains(body, "Ljavax/crypto/Cipher;") || !strings.Contains(body, "Ljava/security/MessageDigest;") {
			continue
		}
		values := make(map[string]embeddedCryptoValue)
		pending := embeddedCryptoValue{}
		invalidateMutable := func() {
			for register, value := range values {
				if value.kind != "int" && value.kind != "string" {
					delete(values, register)
				}
			}
		}
		for _, raw := range method.Body {
			line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
			if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.HasPrefix(line, "packed-switch") || strings.HasPrefix(line, "sparse-switch") {
				clear(values)
				pending = embeddedCryptoValue{}
				continue
			}
			if reg, text, ok := parseConstStringLine(line); ok {
				values[reg] = embeddedCryptoValue{kind: "string", text: text}
				continue
			}
			if constant := embeddedConstRE.FindStringSubmatch(line); constant != nil {
				if n, ok := parseEmbeddedInteger(constant[2]); ok {
					values[constant[1]] = embeddedCryptoValue{kind: "int", number: n}
				}
				continue
			}
			parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
			if len(parts) == 2 && strings.HasPrefix(parts[0], "move-result") {
				values[parts[1]] = pending
				pending = embeddedCryptoValue{}
				continue
			}
			if len(parts) == 3 && strings.HasPrefix(parts[0], "move") {
				values[parts[1]] = values[parts[2]]
				continue
			}
			if len(parts) >= 2 && parts[0] == "new-instance" {
				delete(values, parts[1])
				continue
			}
			call, ok := parseCryptoInvoke(line)
			if !ok {
				if len(parts) >= 2 && !strings.HasPrefix(line, ".") && !strings.HasPrefix(line, "return") && !strings.HasPrefix(line, "check-cast") {
					delete(values, parts[1])
					pending = embeddedCryptoValue{}
					if strings.HasPrefix(line, "aput") || strings.HasPrefix(line, "fill-array-data") {
						invalidateMutable()
					}
				}
				continue
			}
			pending = embeddedCryptoValue{}
			args := make([]embeddedCryptoValue, len(call.registers))
			for i, reg := range call.registers {
				args[i] = values[reg]
			}
			switch {
			case call.classDesc == "Landroid/util/Base64;" && call.method == "decode" && len(args) == 2 && args[0].kind == "string" && len(args[0].text) <= embeddedCodeMaxBytes:
				if data, err := base64.StdEncoding.DecodeString(args[0].text); err == nil {
					pending = embeddedCryptoValue{kind: "bytes", data: data}
				}
			case call.raw == "Ljava/lang/String;-><init>([B)V" && len(args) == 2 && args[1].kind == "bytes" && utf8.Valid(args[1].data):
				values[call.registers[0]] = embeddedCryptoValue{kind: "string", text: string(args[1].data)}
			case call.classDesc == "Ljava/lang/String;" && call.method == "getBytes" && len(args) == 2 && args[0].kind == "string" && args[1].kind == "string" && strings.EqualFold(args[1].text, "UTF-8"):
				pending = embeddedCryptoValue{kind: "bytes", data: []byte(args[0].text)}
			case call.classDesc == "Ljava/security/MessageDigest;" && call.method == "getInstance" && len(args) == 1 && args[0].text == "SHA-256":
				state := []byte(nil)
				pending = embeddedCryptoValue{kind: "digest", digest: &state}
			case call.classDesc == "Ljava/security/MessageDigest;" && call.method == "update" && len(args) == 2 && args[0].digest != nil && args[1].kind == "bytes":
				if len(*args[0].digest)+len(args[1].data) <= 65536 {
					*args[0].digest = append(*args[0].digest, args[1].data...)
				} else {
					delete(values, call.registers[0])
				}
			case call.classDesc == "Ljava/security/MessageDigest;" && call.method == "digest" && len(args) == 1 && args[0].digest != nil:
				sum := sha256.Sum256(*args[0].digest)
				*args[0].digest = nil
				pending = embeddedCryptoValue{kind: "bytes", data: append([]byte(nil), sum[:]...)}
			case call.classDesc == "Ljava/util/Arrays;" && call.method == "copyOfRange" && len(args) == 3 && args[0].kind == "bytes" && args[1].kind == "int" && args[2].kind == "int":
				a, b := args[1].number, args[2].number
				if a >= 0 && b >= a && b <= int64(len(args[0].data)) {
					pending = embeddedCryptoValue{kind: "bytes", data: append([]byte(nil), args[0].data[a:b]...)}
				}
			case call.classDesc == "Ljavax/crypto/spec/SecretKeySpec;" && call.method == "<init>" && len(args) == 3 && args[1].kind == "bytes" && args[2].text == "AES":
				values[call.registers[0]] = embeddedCryptoValue{kind: "key", data: args[1].data}
			case call.classDesc == "Ljavax/crypto/spec/IvParameterSpec;" && call.method == "<init>" && len(args) == 2 && args[1].kind == "bytes":
				values[call.registers[0]] = embeddedCryptoValue{kind: "iv", data: args[1].data}
			case call.classDesc == "Ljavax/crypto/Cipher;" && call.method == "getInstance" && len(args) == 1 && args[0].text == "AES/CBC/PKCS5Padding":
				pending = embeddedCryptoValue{kind: "cbc"}
			case call.classDesc == "Ljavax/crypto/Cipher;" && call.method == "init" && len(args) == 4 && args[0].kind == "cbc" && args[1].kind == "int" && args[1].number == 2 && args[2].kind == "key" && args[3].kind == "iv":
				if (len(args[2].data) == 16 || len(args[2].data) == 24 || len(args[2].data) == 32) && len(args[3].data) == 16 {
					materials = append(materials, embeddedAESMaterial{key: args[2].data, iv: args[3].data, source: unit.path, method: method.Name})
				}
			default:
				// Unknown code may mutate a byte array/digest through an alias.
				invalidateMutable()
			}
		}
	}
	return materials
}

func decryptEmbeddedCBC(data, key, iv []byte) ([]byte, bool) {
	if len(data) == 0 || len(data) > embeddedCodeMaxBytes || len(data)%aes.BlockSize != 0 || len(iv) != aes.BlockSize {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)
	padding := int(plain[len(plain)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(plain) {
		return nil, false
	}
	for _, value := range plain[len(plain)-padding:] {
		if int(value) != padding {
			return nil, false
		}
	}
	return plain[:len(plain)-padding], true
}

func embeddedCipherAssets(classes []embeddedCodeClass, assets map[string][]byte) []embeddedCodePayload {
	var materials []embeddedAESMaterial
	seen := make(map[string]bool)
	for _, unit := range classes {
		for _, material := range embeddedAESParameters(unit) {
			key := hex.EncodeToString(material.key) + hex.EncodeToString(material.iv)
			if !seen[key] && len(materials) < 32 {
				materials = append(materials, material)
				seen[key] = true
			}
		}
	}
	names := make([]string, 0, len(assets))
	for name := range assets {
		names = append(names, name)
	}
	sort.Strings(names)
	var recovered []embeddedCodePayload
	for _, name := range names {
		data := assets[name]
		for _, material := range materials {
			plain, ok := decryptEmbeddedCBC(data, material.key, material.iv)
			if !ok {
				continue
			}
			kind := ""
			if validateEmbeddedDEX(plain) {
				kind = "dex"
			} else if bytes.HasPrefix(plain, []byte("PK\x03\x04")) && embeddedAPKHasCode(plain) {
				kind = "apk"
			}
			if kind == "" {
				payloads, issues := decryptedCodePayloads(plain, name, "AES-CBC/PKCS5Padding; key/IV from proven constant SHA-256 inputs")
				if len(issues) == 0 && len(payloads) > 0 {
					for i := range payloads {
						payloads[i].method = material.method
					}
					recovered = append(recovered, payloads...)
					break
				}
				continue
			}
			recovered = append(recovered, embeddedCodePayload{kind: kind, data: plain, source: name, method: material.method,
				algorithm: "AES-CBC/PKCS5Padding; key/IV from proven constant SHA-256 inputs; executable container verified"})
			break
		}
	}
	return recovered
}

// A second Base64 conversion may hold the repeating XOR key. Candidate keys
// are admitted only from explicit Base64 sites in an in-memory DEX loader.
func embeddedXORAssets(classes []embeddedCodeClass, assets map[string][]byte) []embeddedCodePayload {
	var recovered []embeddedCodePayload
	for _, unit := range classes {
		for mi := range unit.class.Methods {
			method := &unit.class.Methods[mi]
			body := strings.Join(method.Body, "\n")
			if !strings.Contains(body, "xor-int") || !strings.Contains(body, "aput-byte") || !strings.Contains(body, "rem-int") || !strings.Contains(body, "Ljava/nio/ByteBuffer;") {
				continue
			}
			var texts []string
			for i, line := range method.Body {
				_, literal, ok := parseConstStringLine(strings.TrimSpace(line))
				if !ok || len(literal) > 65536 {
					continue
				}
				near := strings.Join(method.Body[i:min(i+5, len(method.Body))], "\n")
				if !strings.Contains(near, "Landroid/util/Base64;->decode") {
					continue
				}
				decoded, err := base64.StdEncoding.DecodeString(literal)
				if err == nil && utf8.Valid(decoded) {
					texts = append(texts, string(decoded))
				}
			}
			if len(texts) < 2 {
				continue
			}
			data, found := assets["assets/"+texts[0]]
			if !found {
				data, found = assets[texts[0]]
			}
			key, err := base64.StdEncoding.DecodeString(texts[1])
			if !found || err != nil || len(key) < 2 || len(key) > 256 || len(data) > embeddedCodeMaxBytes {
				continue
			}
			plain := make([]byte, len(data))
			for i, value := range data {
				plain[i] = value ^ key[i%len(key)]
			}
			if validateEmbeddedDEX(plain) {
				recovered = append(recovered, embeddedCodePayload{kind: "dex", data: plain, source: "assets/" + texts[0], method: method.Name, algorithm: "literal Base64 key + repeating XOR; DEX SHA-1/Adler-32 verified"})
			}
		}
	}
	return recovered
}

func parseEmbeddedInteger(literal string) (int64, bool) {
	n, err := strconv.ParseInt(literal, 0, 64)
	return n, err == nil
}
