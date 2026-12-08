package pipeline

import (
	"bytes"
	"compress/flate"
	"context"
	"debug/elf"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"regexp"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
)

var embeddedFieldRE = regexp.MustCompile(`(L[^;\s]+;->[^\s:]+:\[[BI])`)

type embeddedStaticArrayState struct {
	array embeddedLiteralArray
	valid bool
}

// Recover straight-line literal field initializations independently of unrelated
// String/SecureRandom setup. A branch or unknown array mutation invalidates the
// corresponding register; arbitrary initializers are never called.
func embeddedLiteralStatics(classes []embeddedCodeClass) map[string]apkloader.OwnedStaticValue {
	values := make(map[string]apkloader.OwnedStaticValue)
	for _, unit := range classes {
		for mi := range unit.class.Methods {
			method := &unit.class.Methods[mi]
			if method.Name != "<clinit>" {
				continue
			}
			if strings.Contains(strings.Join(method.Body, "\n"), ".catch") {
				continue
			}
			arrays := embeddedMethodArrays(method)
			active := make(map[string]*embeddedStaticArrayState)
			fields := make(map[string]*embeddedStaticArrayState)
			returned := false
			for _, raw := range method.Body {
				line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
				if strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.HasPrefix(line, "throw") || strings.HasPrefix(line, "packed-switch") || strings.HasPrefix(line, "sparse-switch") {
					break
				}
				if line == "return-void" {
					returned = true
					break
				}
				parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
				if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
					active[parts[1]] = active[parts[2]]
					continue
				}
				if fill := embeddedFillRE.FindStringSubmatch(line); fill != nil {
					state := active[fill[1]]
					if state == nil {
						state = &embeddedStaticArrayState{}
						active[fill[1]] = state
					}
					state.array, state.valid = arrays[fill[2]], len(arrays[fill[2]].values) > 0
					continue
				}
				if strings.HasPrefix(line, "sget-object") && len(parts) >= 3 {
					if field := embeddedFieldRE.FindStringSubmatch(line); field != nil {
						active[parts[1]] = fields[field[1]]
					}
					continue
				}
				if strings.HasPrefix(line, "sput-object") {
					field := embeddedFieldRE.FindStringSubmatch(line)
					if len(parts) < 3 || field == nil {
						continue
					}
					fields[field[1]] = active[parts[1]]
					continue
				}
				if strings.HasPrefix(line, "aput") && len(parts) >= 3 {
					if state := active[parts[2]]; state != nil {
						state.valid = false
					}
					continue
				}
				if call, ok := parseCryptoInvoke(line); ok {
					for _, reg := range call.registers {
						if state := active[reg]; state != nil {
							state.valid = false
						}
					}
					if call.classDesc != "Ljava/security/SecureRandom;" {
						for _, state := range fields {
							if state != nil {
								state.valid = false
							}
						}
					}
					continue
				}
				if len(parts) >= 2 && !strings.HasPrefix(line, ".") && !strings.HasPrefix(line, ":") && !strings.HasPrefix(line, "return") {
					delete(active, parts[1])
				}
			}
			if !returned {
				continue
			}
			for descriptor, state := range fields {
				if state == nil || !state.valid || len(state.array.values) > 65536 {
					continue
				}
				typeName := "[B"
				if state.array.width == 4 {
					typeName = "[I"
				}
				if !strings.HasSuffix(descriptor, ":"+typeName) {
					continue
				}
				value := apkloader.OwnedStaticValue{Kind: apkloader.StaticArray, TypeName: typeName, Transformed: true, Operations: []string{"literal-static-array"}}
				for _, number := range state.array.values {
					if state.array.width == 1 {
						number = int64(int8(number))
					} else {
						number = int64(int32(number))
					}
					value.Elements = append(value.Elements, apkloader.OwnedStaticValue{Kind: apkloader.StaticIntegral, Int64: number})
				}
				values[descriptor] = value
			}
		}
	}
	return values
}

func embeddedByteFactory(ctx context.Context, index *embeddedCodeIndex, descriptor string) ([]byte, bool) {
	if index.foldSteps >= 64_000_000 {
		index.foldBudgeted = true
		return nil, false
	}
	method, found := index.bundle.Resolver.Resolve(descriptor)
	if !found || !method.IsStatic() || len(method.Parameters) != 0 || method.ReturnType != "[B" {
		return nil, false
	}
	value, result, ok := apkloader.EvaluateOwnedStaticMethod(ctx, method, index.bundle.Resolver, index.bundle.Statics, nil, embeddedPureConfig())
	index.foldSteps += result.Steps
	if result.Status == apkloader.DalvikEmulationBudgetExhausted {
		index.foldBudgeted = true
	}
	if !ok || value.Kind != apkloader.StaticArray || len(value.Elements) != 32 {
		return nil, false
	}
	data := make([]byte, 32)
	for i, element := range value.Elements {
		if element.Kind != apkloader.StaticIntegral {
			return nil, false
		}
		data[i] = byte(element.Int64)
	}
	return data, true
}

func validEmbeddedELF(data []byte) bool {
	if len(data) < 64 || len(data) > embeddedCodeMaxBytes || !bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) {
		return false
	}
	// Check table/section extents before debug/elf reads the string table.
	var order binary.ByteOrder = binary.LittleEndian
	if data[5] == byte(elf.ELFDATA2MSB) {
		order = binary.BigEndian
	} else if data[5] != byte(elf.ELFDATA2LSB) {
		return false
	}
	var phoff, shoff uint64
	var phsize, phcount, shsize, shcount uint16
	wide := data[4] == byte(elf.ELFCLASS64)
	if wide {
		phoff, shoff = order.Uint64(data[32:40]), order.Uint64(data[40:48])
		phsize, phcount, shsize, shcount = order.Uint16(data[54:56]), order.Uint16(data[56:58]), order.Uint16(data[58:60]), order.Uint16(data[60:62])
	} else if data[4] == byte(elf.ELFCLASS32) {
		phoff, shoff = uint64(order.Uint32(data[28:32])), uint64(order.Uint32(data[32:36]))
		phsize, phcount, shsize, shcount = order.Uint16(data[42:44]), order.Uint16(data[44:46]), order.Uint16(data[46:48]), order.Uint16(data[48:50])
	} else {
		return false
	}
	within := func(offset, size uint64) bool { return offset <= uint64(len(data)) && size <= uint64(len(data))-offset }
	if phcount == 0 || phcount == 0xffff || (shcount == 0 && shoff != 0) || !within(phoff, uint64(phsize)*uint64(phcount)) || !within(shoff, uint64(shsize)*uint64(shcount)) {
		return false
	}
	if (wide && (phsize < 56 || (shcount > 0 && shsize < 64))) || (!wide && (phsize < 32 || (shcount > 0 && shsize < 40))) {
		return false
	}
	for i := uint64(0); i < uint64(shcount); i++ {
		section := data[shoff+i*uint64(shsize) : shoff+(i+1)*uint64(shsize)]
		var flags uint64
		if wide {
			flags = order.Uint64(section[8:16])
		} else {
			flags = uint64(order.Uint32(section[8:12]))
		}
		// debug/elf can decompress section data internally. Admit only raw
		// sections here so an untrusted compressed string table cannot expand
		// beyond the recovery image's byte budget during header validation.
		if flags&uint64(elf.SHF_COMPRESSED) != 0 {
			return false
		}
		if elf.SectionType(order.Uint32(section[4:8])) == elf.SHT_NOBITS {
			continue
		}
		var offset, size uint64
		if wide {
			offset, size = order.Uint64(section[24:32]), order.Uint64(section[32:40])
		} else {
			offset, size = uint64(order.Uint32(section[16:20])), uint64(order.Uint32(section[20:24]))
		}
		if !within(offset, size) {
			return false
		}
	}
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer file.Close()
	if file.Type != elf.ET_DYN || len(file.Progs) == 0 {
		return false
	}
	for _, program := range file.Progs {
		if program.Off > uint64(len(data)) || program.Filesz > uint64(len(data))-program.Off {
			return false
		}
	}
	for _, section := range file.Sections {
		if section.Type != elf.SHT_NOBITS && (section.Offset > uint64(len(data)) || section.Size > uint64(len(data))-section.Offset) {
			return false
		}
	}
	return true
}

func recoverEmbeddedNative(ctx context.Context, index *embeddedCodeIndex, signers [][]byte) ([]embeddedCodePayload, bool, error) {
	var payloads []embeddedCodePayload
	for _, unit := range index.classes {
		for mi := range unit.class.Methods {
			method := &unit.class.Methods[mi]
			body := strings.Join(method.Body, "\n")
			if !strings.Contains(body, "Ljava/lang/System;->load(Ljava/lang/String;)V") || !strings.Contains(body, "Ljava/util/zip/Inflater;-><init>(Z)V") {
				continue
			}
			var factories []string
			var multipliers []int64
			var encoded string
			maskFields := make(map[string]int)
			for i, raw := range method.Body {
				line := strings.TrimSpace(raw)
				if _, ok := parseCryptoInvoke(line); ok && strings.HasPrefix(line, "invoke-static") {
					if member := embeddedMemberRE.FindStringSubmatch(line); member != nil && strings.HasSuffix(member[1], "()[B") {
						factories = append(factories, member[1])
					}
				}
				if strings.HasPrefix(line, "mul-int/lit") {
					fields := strings.Fields(strings.ReplaceAll(line, ",", ""))
					if len(fields) == 4 {
						if value, ok := parseEmbeddedInteger(fields[3]); ok {
							multipliers = append(multipliers, value)
						}
					}
				}
				if strings.HasPrefix(line, "sget-object") {
					if field := embeddedFieldRE.FindStringSubmatch(line); field != nil {
						maskFields[field[1]]++
					}
				}
				reg, literal, ok := parseConstStringLine(line)
				if !ok || len(literal) < 128 || i+1 >= len(method.Body) {
					continue
				}
				call, ok := parseCryptoInvoke(strings.TrimSpace(method.Body[i+1]))
				if !ok || len(call.registers) != 1 || call.registers[0] != reg {
					continue
				}
				member := embeddedMemberRE.FindStringSubmatch(method.Body[i+1])
				if member == nil {
					continue
				}
				if cached, found := index.foldCache[member[1]+"\x00"+literal]; found && cached.ok {
					encoded = cached.value
				}
			}
			if len(factories) != 4 || len(multipliers) != 2 || encoded == "" {
				return payloads, true, fmt.Errorf("native packing parameters could not be statically resolved")
			}
			var mask []byte
			for descriptor, count := range maskFields {
				value, found := index.bundle.Statics.Resolve(descriptor)
				if count < 2 || !found || value.Kind != apkloader.StaticArray || len(value.Elements) != 16 {
					continue
				}
				if len(mask) != 0 {
					return payloads, true, fmt.Errorf("ambiguous native XOR mask fields")
				}
				mask = make([]byte, 16)
				for i, element := range value.Elements {
					if element.Kind != apkloader.StaticIntegral {
						return payloads, true, fmt.Errorf("native XOR mask is not a concrete byte array")
					}
					mask[i] = byte(element.Int64)
				}
			}
			if len(mask) != 16 {
				return payloads, true, fmt.Errorf("native XOR mask could not be statically resolved")
			}
			var parts [][]byte
			for _, descriptor := range factories {
				value, ok := embeddedByteFactory(ctx, index, descriptor)
				if !ok {
					return payloads, true, fmt.Errorf("native key factory is not a concrete pure method: %s", descriptor)
				}
				parts = append(parts, value)
			}
			ciphertext, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return payloads, true, fmt.Errorf("native Base64 data failed validation")
			}
			compressed := make([]byte, len(ciphertext))
			for i, value := range ciphertext {
				compressed[i] = value ^ parts[0][i&31] ^ parts[1][i&31] ^ parts[2][i&31] ^ parts[3][i&31] ^ mask[i&15] ^ byte(int64(i)*multipliers[0])
			}
			reader := bytes.NewReader(compressed)
			inflate := flate.NewReader(reader)
			image, inflateErr := io.ReadAll(io.LimitReader(inflate, embeddedCodeMaxBytes+1))
			closeErr := inflate.Close()
			if inflateErr != nil || closeErr != nil || len(image) < 64 || len(image) > embeddedCodeMaxBytes || reader.Len() != 0 {
				return payloads, true, fmt.Errorf("protected native deflate data failed validation")
			}
			if len(signers) == 0 {
				return payloads, true, fmt.Errorf("native header key requires the APK signing certificate")
			}
			found := false
			for _, signer := range signers {
				if len(signer) != 32 {
					continue
				}
				plain := append([]byte(nil), image...)
				for i := 0; i < 64; i++ {
					plain[i] ^= signer[i&31] ^ mask[i&15] ^ byte(int64(i)*multipliers[1])
				}
				if !validEmbeddedELF(plain) {
					continue
				}
				payloads = append(payloads, embeddedCodePayload{kind: "elf", data: plain, source: unit.path, method: method.Name,
					algorithm: "pure byte-array key factories + XOR/deflate; APK certificate SHA-256 header key; ELF headers/segments verified"})
				found = true
				break
			}
			if !found {
				return payloads, true, fmt.Errorf("native ELF header did not match an APK certificate key")
			}
		}
	}
	return payloads, len(payloads) > 0, nil
}
