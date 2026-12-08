package apkloader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// This is a deliberately narrow known-code profile, not a general claim that
// arbitrary XOR-looking code implements this transform. The complete Dalvik
// instruction stream (including branch targets, registers and constants) is
// matched, with table indices normalized and important references checked.
// Keys and endpoint values are always read from the input, never from a sample
// database. A changed decoder is left unresolved rather than guessed.
const metadataENCProfile = "4568b9a9e4080e769d9c41ee0343f774a7409f47da38e4a681bc5b7847ccee2a"

const metadataENCReferenceProfile = "978f07ac60f8d7ee173d095e237f7c6b455fa2c8469a5c7e8f46232c7d50ab7b"

type metadataENCDecoder struct {
	keys   [2][16]byte
	source string
	method string
}

func metadataAssetsHaveENC(assets []DecodedMetadataAsset) bool {
	for _, asset := range assets {
		if bytes.Contains(asset.JSON, []byte(`"ENC:`)) {
			return true
		}
	}
	return false
}

func discoverMetadataENCDecoder(ctx context.Context, root *os.Root) *metadataENCDecoder {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	dir, err := root.Open(".")
	if err != nil {
		return nil
	}
	defer dir.Close()
	entries, err := dir.ReadDir(4097)
	if err != nil || len(entries) > 4096 {
		return nil
	}
	var sources []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "classes") || !strings.HasSuffix(name, ".dex") {
			continue
		}
		middle := strings.TrimSuffix(strings.TrimPrefix(name, "classes"), ".dex")
		valid := true
		for _, ch := range middle {
			valid = valid && ch >= '0' && ch <= '9'
		}
		if valid {
			sources = append(sources, name)
		}
	}
	if len(sources) > 16 {
		return nil
	}
	sort.Strings(sources)
	remaining := int64(64 << 20)
	var found *metadataENCDecoder
	for _, source := range sources {
		if ctx.Err() != nil {
			return nil
		}
		limit := remaining
		if limit > 32<<20 {
			limit = 32 << 20
		}
		data, err := readMetadataAsset(root, source, limit)
		if err != nil {
			continue
		}
		remaining -= int64(len(data))
		p, err := ParseDEXLazy(ctx, data)
		if err != nil {
			continue
		}
		decoder := metadataENCFromDEX(ctx, p)
		p.Close()
		if decoder == nil {
			continue
		}
		decoder.source = source
		if found != nil && found.keys != decoder.keys {
			return nil // Conflicting implementations cannot be selected safely.
		}
		found = decoder
	}
	return found
}

func metadataENCFromDEX(ctx context.Context, p *DEXParser) *metadataENCDecoder {
	var found *metadataENCDecoder
	for _, c := range p.GetClasses() {
		if ctx.Err() != nil {
			return nil
		}
		for _, m := range c.DirectMethods {
			if ctx.Err() != nil {
				return nil
			}
			if m.ReturnType != "Ljava/lang/String;" || len(m.Parameters) != 1 || m.Parameters[0] != "Ljava/lang/String;" || m.AccessFlags&8 == 0 {
				continue
			}
			code := m.EnsureCode()
			if code == nil || len(code.Insns) != 124 {
				continue
			}
			fields, ok := metadataENCProfileFields(p, c, code)
			if !ok || !metadataENCWrapper(ctx, p, m.MethodIdx) {
				continue
			}
			keys, ok := metadataENCInitialKeys(p, c, fields)
			if !ok {
				continue
			}
			decoder := &metadataENCDecoder{keys: keys, method: c.ClassName + "->" + m.Name + "(Ljava/lang/String;)Ljava/lang/String;"}
			if found != nil && found.keys != decoder.keys {
				return nil
			}
			found = decoder
		}
		p.releaseClassCode(c)
	}
	return found
}

func metadataENCProfileFields(p *DEXParser, c *ClassDef, code *CodeItem) ([2]uint32, bool) {
	var fields [2]uint32
	words := append([]uint16(nil), code.Insns...)
	fieldCount, base64Calls, copyCalls, stringCalls := 0, 0, 0, 0
	for _, in := range DecodeMethodIR(words, nil) {
		if in.RefKind != RefNone {
			if int(in.Offset)+1 >= len(words) {
				return fields, false
			}
			words[in.Offset+1] = 0
			if in.Op == 0x1b {
				words[in.Offset+2] = 0
			}
		}
		switch in.RefKind {
		case RefNone:
		case RefString:
			if in.RefIdx >= uint32(len(p.strings)) {
				return fields, false
			}
			switch p.GetStringByIndex(in.RefIdx) {
			case "cipherText", "data", "copyOf(this, size)", "":
			default:
				return fields, false
			}
		case RefType:
			switch p.GetTypeByIndex(in.RefIdx) {
			case "[B", "Ljava/lang/String;":
			default:
				return fields, false
			}
		case RefField:
			f := p.GetFieldByID(in.RefIdx)
			if f == nil {
				return fields, false
			}
			if in.Op == 0x62 && f.ClassName == c.ClassName && f.TypeName == "[B" {
				if fieldCount >= 2 {
					return fields, false
				}
				fields[fieldCount] = in.RefIdx
				fieldCount++
			} else if !((f.ClassName == "Lv50;" && f.TypeName == "I" && (f.FieldName == "a0" || f.FieldName == "a1" || f.FieldName == "a2")) ||
				(f.ClassName == "Lgx;" && f.TypeName == "Ljava/nio/charset/Charset;" && f.FieldName == "a0")) {
				return fields, false
			}
		case RefMethod:
			ref := p.GetMethodByID(in.RefIdx)
			if ref == nil {
				return fields, false
			}
			sig := ref.ClassName + "->" + ref.MethodName + "(" + strings.Join(ref.Parameters, "") + ")" + ref.ReturnType
			switch sig {
			case "Landroid/util/Base64;->decode(Ljava/lang/String;I)[B":
				base64Calls++
			case "Ljava/util/Arrays;->copyOf([BI)[B":
				copyCalls++
			case "Ljava/lang/String;-><init>([BLjava/nio/charset/Charset;)V", "Ljava/lang/String;->length()I":
				stringCalls++
			case "Le60;->b4(Ljava/lang/Object;Ljava/lang/String;)V", "Le60;->b3(Ljava/lang/Object;Ljava/lang/String;)V",
				"Le60;->f2(II)Ly50;", "Le60;->e9(Ly50;I)Lv50;":
			default:
				return fields, false
			}
		default:
			return fields, false
		}
	}
	buf := make([]byte, len(words)*2)
	for i, word := range words {
		binary.LittleEndian.PutUint16(buf[2*i:], word)
	}
	sum := sha256.Sum256(buf)
	refs, ok := metadataENCResolvedReferences(p, c, code)
	return fields, ok && refs == metadataENCReferenceProfile && hex.EncodeToString(sum[:]) == metadataENCProfile && fieldCount == 2 && fields[0] != fields[1] && base64Calls == 1 && copyCalls == 1 && stringCalls == 2
}

// Reference roles are fingerprinted at their exact instruction offsets. This
// prevents a table-index normalization from accepting swapped range fields,
// a different charset, or a different call with an otherwise identical shape.
func metadataENCResolvedReferences(p *DEXParser, c *ClassDef, code *CodeItem) (string, bool) {
	var refs strings.Builder
	keys := make(map[uint32]int)
	for _, in := range DecodeMethodIR(code.Insns, nil) {
		if in.RefKind == RefNone {
			continue
		}
		var value string
		switch in.RefKind {
		case RefString:
			value = p.GetStringByIndex(in.RefIdx)
		case RefType:
			value = p.GetTypeByIndex(in.RefIdx)
		case RefField:
			f := p.GetFieldByID(in.RefIdx)
			if f == nil {
				return "", false
			}
			if f.ClassName == c.ClassName && f.TypeName == "[B" {
				index, exists := keys[in.RefIdx]
				if !exists {
					index = len(keys)
					keys[in.RefIdx] = index
				}
				value = fmt.Sprintf("$SELF->KEY%d:[B", index)
			} else {
				value = f.ClassName + "->" + f.FieldName + ":" + f.TypeName
			}
		case RefMethod:
			m := p.GetMethodByID(in.RefIdx)
			if m == nil {
				return "", false
			}
			value = m.ClassName + "->" + m.MethodName + "(" + strings.Join(m.Parameters, "") + ")" + m.ReturnType
		default:
			return "", false
		}
		fmt.Fprintf(&refs, "%d:%d:%q\n", in.Offset, in.RefKind, value)
	}
	sum := sha256.Sum256([]byte(refs.String()))
	return hex.EncodeToString(sum[:]), true
}

// Require a prefix-aware wrapper that slices off exactly four characters and
// passes that substring to the matched decoder. Unrelated ENC: literals do not
// authorize applying the transform to JSON values.
func metadataENCWrapper(ctx context.Context, p *DEXParser, decoderID uint32) bool {
	for _, c := range p.GetClasses() {
		for _, m := range c.DirectMethods {
			if ctx.Err() != nil {
				return false
			}
			if m.AccessFlags&8 == 0 || m.ReturnType != "Ljava/lang/String;" || len(m.Parameters) != 1 || m.Parameters[0] != "Ljava/lang/String;" {
				continue
			}
			code := m.EnsureCode()
			if code == nil || len(code.Insns) > 96 || code.InsSize != 1 || code.RegistersSize < 1 {
				p.releaseClassCode(c)
				continue
			}
			insns := DecodeMethodIR(code.Insns, nil)
			inputReg := code.RegistersSize - 1
			prefixChecked, sliced := false, false
			markerReg, cutReg, outputReg := uint16(0xffff), uint16(0xffff), uint16(0xffff)
			sliceResult := -1
			for i, in := range insns {
				if in.RefKind == RefString && p.GetStringByIndex(in.RefIdx) == "ENC:" {
					markerReg = in.Regs[0]
				}
				if in.Op >= 0x12 && in.Op <= 0x15 && in.Imm == 4 {
					cutReg = in.Regs[0]
				}
				if sliced && i != sliceResult && !in.IsInvoke() && in.RegCount > 0 && in.Regs[0] == outputReg {
					sliced = false // The substring register was overwritten.
				}
				if in.RefKind != RefMethod {
					continue
				}
				ref := p.GetMethodByID(in.RefIdx)
				if ref == nil {
					continue
				}
				if in.Op == 0x71 && ref.ClassName == "Lkotlin/text/a1;" && ref.MethodName == "d0" && strings.Join(ref.Parameters, "") == "Ljava/lang/String;ZLjava/lang/String;" && ref.ReturnType == "Z" &&
					in.RegCount == 3 && in.Regs[0] == inputReg && in.Regs[2] == markerReg && i+2 < len(insns) &&
					insns[i+1].Op == 0x0a && insns[i+2].Op == 0x38 && insns[i+2].Regs[0] == insns[i+1].Regs[0] {
					prefixChecked = true
				}
				if prefixChecked && ref.ClassName == "Ljava/lang/String;" && ref.MethodName == "substring" && ref.ReturnType == "Ljava/lang/String;" && strings.Join(ref.Parameters, "") == "I" && in.RegCount == 2 && in.Regs[0] == inputReg && in.Regs[1] == cutReg && i+1 < len(insns) && insns[i+1].Op == 0x0c {
					outputReg, sliced = insns[i+1].Regs[0], true
					sliceResult = i + 1
				}
				if sliced && in.RefIdx == decoderID && in.RegCount == 1 && in.Regs[0] == outputReg && in.Op == 0x71 {
					p.releaseClassCode(c)
					return true
				}
			}
			p.releaseClassCode(c)
		}
	}
	return false
}

func metadataENCInitialKeys(p *DEXParser, c *ClassDef, fields [2]uint32) ([2][16]byte, bool) {
	var out [2][16]byte
	var found [2]bool
	var declared [2]bool
	for _, f := range c.StaticFields {
		for i, field := range fields {
			if f.FieldIdx == field {
				if f.AccessFlags&0x18 != 0x18 || f.TypeName != "[B" {
					return out, false
				}
				declared[i] = true
			}
		}
	}
	if !declared[0] || !declared[1] {
		return out, false
	}
	for _, m := range c.DirectMethods {
		if m.Name != "<clinit>" {
			continue
		}
		code := m.EnsureCode()
		if code == nil || len(code.Insns) > 256 {
			return out, false
		}
		insns := DecodeMethodIR(code.Insns, nil)
		for i, in := range insns {
			if in.Op != 0x26 || i == 0 || i+1 >= len(insns) {
				continue
			}
			before, after := insns[i-1], insns[i+1]
			if before.Op != 0x23 || p.GetTypeByIndex(before.RefIdx) != "[B" || before.Regs[0] != in.Regs[0] || after.Op != 0x69 || after.Regs[0] != in.Regs[0] {
				continue
			}
			for index, field := range fields {
				if after.RefIdx != field {
					continue
				}
				values, err := decodeOwnedFillArray(code.Insns, in.Offset, in.Imm, 16)
				payload := int64(in.Offset) + in.Imm
				if found[index] || err != nil || len(values) != 16 || payload < 0 || payload+1 >= int64(len(code.Insns)) || code.Insns[payload+1] != 1 {
					return out, false
				}
				for j, value := range values {
					out[index][j] = byte(value)
				}
				found[index] = true
			}
		}
	}
	return out, found[0] && found[1]
}

func (d *metadataENCDecoder) decode(value string) (string, bool) {
	if !strings.HasPrefix(value, "ENC:") || len(value) > 16384 {
		return "", false
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "ENC:"))
	if err != nil || len(data) == 0 || len(data) > 8192 {
		return "", false
	}
	for i := 0; i+1 < len(data); i += 2 {
		data[i], data[i+1] = data[i+1], data[i]
	}
	for i := range data {
		data[i] ^= d.keys[0][i%16] ^ d.keys[1][i%16]
	}
	if !utf8.Valid(data) {
		return "", false
	}
	for _, ch := range string(data) {
		if unicode.IsControl(ch) && ch != '\n' && ch != '\r' && ch != '\t' {
			return "", false
		}
	}
	return string(data), true
}

func decodeMetadataENCJSON(data []byte, decoder *metadataENCDecoder) ([]byte, int) {
	var value any
	reader := json.NewDecoder(bytes.NewReader(data))
	reader.UseNumber()
	if reader.Decode(&value) != nil {
		return data, 0
	}
	count := 0
	var visit func(any, int) any
	visit = func(value any, depth int) any {
		if depth > 64 || count >= 4096 {
			return value
		}
		switch v := value.(type) {
		case string:
			if decoded, ok := decoder.decode(v); ok {
				count++
				return decoded
			}
		case []any:
			for i := range v {
				v[i] = visit(v[i], depth+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				v[key] = visit(v[key], depth+1)
			}
		}
		return value
	}
	value = visit(value, 0)
	if count == 0 {
		return data, 0
	}
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(out) > metadataAssetMaxJSON {
		return data, 0
	}
	return out, count
}
