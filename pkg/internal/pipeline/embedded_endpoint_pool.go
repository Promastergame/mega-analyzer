package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// The endpoint-pool check recognizes a cached hex decoder wrapped around two
// repeating XOR passes. Its output is configuration evidence only: use at a
// particular network call is a separate question.
func embeddedEndpointDecoders(index *embeddedCodeIndex) map[string]string {
	methods := make(map[string]*types.SmaliMethod)
	for _, unit := range index.classes {
		for i := range unit.class.Methods {
			m := &unit.class.Methods[i]
			methods[devicePostMethodID(unit.class.Name, m.Name, m.Params, m.ReturnType)] = m
		}
	}
	lookup := func(call types.Invoke) *types.SmaliMethod {
		return methods[devicePostMethodID(call.Class, call.Method, call.Params, call.ReturnType)]
	}
	decoders := make(map[string]string)
	for id, method := range methods {
		if !method.Access.IsStatic() || method.Params != "Ljava/lang/String;" || method.ReturnType != "Ljava/lang/String;" || len(method.Body) > 256 {
			continue
		}
		var key, keyRegister string
		for _, instruction := range method.Instructions {
			if !strings.HasPrefix(instruction.Opcode, "const-string") {
				continue
			}
			register, value, ok := embeddedFoldStringConstant(embeddedFoldLine(instruction.Raw))
			if !ok || value == "" {
				continue
			}
			if key != "" || strings.IndexFunc(value, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
				key = ""
				break
			}
			key, keyRegister = value, register
		}
		if len(key) < 4 || len(key) > 64 || !endpointDecodeShape(method, keyRegister, lookup) {
			continue
		}
		decoders[id] = key
	}
	return decoders
}

func endpointDecodeShape(method *types.SmaliMethod, keyRegister string, lookup func(types.Invoke) *types.SmaliMethod) bool {
	var hexCall, xorCall types.Invoke
	var charAt, reverseAppend types.Invoke
	var result, constructor bool
	for _, call := range method.Invokes {
		switch {
		case call.FullSignature() == "java.lang.String->charAt(I)C" && len(call.Registers) == 2 && call.Registers[0] == keyRegister:
			charAt = call
		case call.FullSignature() == "java.lang.StringBuilder->append(C)Ljava/lang/StringBuilder;" && len(call.Registers) == 2 &&
			charAt.Line > 0 && call.Registers[1] == directInvokeResultRegister(method, charAt, call):
			reverseAppend = call
		case call.Params == "Ljava/lang/String;" && call.ReturnType == "[B" && lookup(call) != nil:
			hexCall = call
		case call.Params == "[B" && call.ReturnType == "[B" && lookup(call) != nil:
			xorCall = call
		case call.FullSignature() == "java.lang.String-><init>([B)V":
			result = xorCall.Line > 0 && len(call.Registers) == 2 && call.Registers[1] == directInvokeResultRegister(method, xorCall, call)
		}
	}
	if reverseAppend.Line == 0 || !result || hexCall.Line == 0 || hexCall.Line >= xorCall.Line || hexCall.Class != xorCall.Class ||
		len(hexCall.Registers) != 2 || len(xorCall.Registers) != 2 || hexCall.Registers[0] != xorCall.Registers[0] ||
		xorCall.Registers[1] != directInvokeResultRegister(method, hexCall, xorCall) {
		return false
	}
	for _, call := range method.Invokes {
		if call.Class == hexCall.Class && call.Method == "<init>" && call.Params == "Ljava/lang/String;Ljava/lang/String;" &&
			len(call.Registers) == 3 && call.Registers[0] == hexCall.Registers[0] && call.Registers[1] == keyRegister && call.Line < hexCall.Line {
			constructor = true
		}
	}
	hexMethod, xorMethod := lookup(hexCall), lookup(xorCall)
	if len(hexMethod.Body) > 256 || len(xorMethod.Body) > 256 {
		return false
	}
	wrapper, hexBody, xorBody := strings.Join(method.Body, "\n"), strings.Join(hexMethod.Body, "\n"), strings.Join(xorMethod.Body, "\n")
	return constructor &&
		strings.Contains(wrapper, ", -1") && strings.Contains(wrapper, "if-ltz") &&
		strings.Contains(hexBody, "div-int/lit8") && strings.Contains(hexBody, "mul-int/lit8") && strings.Contains(hexBody, "aput-byte") &&
		strings.Count(xorBody, "xor-int") == 2 && strings.Count(xorBody, "rem-int") == 2 &&
		strings.Count(xorBody, "aput-byte") == 2 && strings.Count(xorBody, "iget-object") >= 4
}

func embeddedEndpointPool(plain string) []string {
	endpoints := strings.Split(strings.TrimSuffix(plain, "*"), "*")
	if len(endpoints) < 2 || len(endpoints) > 32 {
		return nil
	}
	for _, endpoint := range endpoints {
		host, port, err := net.SplitHostPort(endpoint)
		portNumber, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || portNumber == 0 || (net.ParseIP(host) == nil && !networkrefs.IsURLHostname(host)) {
			return nil
		}
	}
	return endpoints
}

func decodeEmbeddedXORString(encoded, key string) string {
	if encoded == "" || len(encoded) > 4096 || key == "" {
		return ""
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		return ""
	}
	for i := range decoded {
		position := i % len(key)
		decoded[i] ^= key[position] ^ key[len(key)-1-position]
	}
	return string(decoded)
}

func (p *Pipeline) recordEmbeddedEndpointPools(analysis *types.FileAnalysis, class *types.SmaliClass, decoders map[string]string) {
	if analysis == nil || class == nil || len(decoders) == 0 {
		return
	}
	for i := range class.Methods {
		method := &class.Methods[i]
		if len(analysis.RecoveredArtifacts) >= 64 {
			return
		}
		decoded := make(map[int]string)
		for _, call := range method.Invokes {
			key := decoders[devicePostMethodID(call.Class, call.Method, call.Params, call.ReturnType)]
			if key == "" || !strings.HasPrefix(strings.TrimSpace(call.Raw), "invoke-static") {
				continue
			}
			encoded := devicePostStringArg(method, call)
			plain := decodeEmbeddedXORString(encoded, key)
			if !validEmbeddedEndpointPlaintext(plain) {
				continue
			}
			fragment := plain == "http://" || plain == "https://" || (len(plain) <= 128 && strings.HasPrefix(plain, "/") && !strings.HasPrefix(plain, "//"))
			endpoints := embeddedEndpointPool(plain)
			urls := networkrefs.LiteralURLs(plain)
			fullURL := len(urls) == 1 && urls[0] == plain
			if !fragment && len(endpoints) == 0 && !fullURL && !isStaticNetworkValue(plain) {
				continue
			}
			p.publishEmbeddedEndpointString(analysis, class, method, call, plain)
			if fragment {
				decoded[call.Line] = plain
			}
			if len(endpoints) == 0 {
				continue
			}
			for _, value := range endpoints {
				if len(analysis.RecoveredArtifacts) >= 64 {
					return
				}
				item := endpointCandidateArtifact("endpoint_config_candidate", value, method.FullSignature(class.Name), call.Line,
					"Hex and repeating XOR pattern in the local decoder; runtime selection and use are unverified.")
				appendEmbeddedEndpointCandidate(analysis, item)
			}
		}
		if line, template := embeddedURLBuilderTemplate(method, decoded); template != "" && len(analysis.RecoveredArtifacts) < 64 {
			item := endpointCandidateArtifact("endpoint_url_template", template, method.FullSignature(class.Name), line,
				"Decoded constants feed a StringBuilder with an array element between them. Host selection and any appended request path remain unresolved.")
			appendEmbeddedEndpointCandidate(analysis, item)
		}
	}
}

func endpointCandidateArtifact(kind, value, method string, line int, reason string) types.RecoveredArtifact {
	item := newRecoveredArtifact(kind, []byte(value), method, uint32(line), 0, value).artifact
	item.SourceLine, item.SourceOffset = line, 0
	item.Status, item.Reason = "candidate", reason
	return item
}

func embeddedURLBuilderTemplate(method *types.SmaliMethod, decoded map[int]string) (int, string) {
	if len(decoded) < 2 {
		return 0, ""
	}
	const appendString = "java.lang.StringBuilder->append(Ljava/lang/String;)Ljava/lang/StringBuilder;"
	for i, first := range method.Invokes {
		prefix := decoded[first.Line]
		if (prefix != "http://" && prefix != "https://") || i+5 >= len(method.Invokes) {
			continue
		}
		scheme, host, last, path, output := method.Invokes[i+1], method.Invokes[i+2], method.Invokes[i+3], method.Invokes[i+4], method.Invokes[i+5]
		suffix := decoded[last.Line]
		parsed, err := url.ParseRequestURI(suffix)
		if err != nil || parsed.RawQuery != "" || !strings.HasPrefix(suffix, "/") || strings.HasPrefix(suffix, "//") ||
			scheme.FullSignature() != appendString || host.FullSignature() != appendString || path.FullSignature() != appendString ||
			output.FullSignature() != "java.lang.StringBuilder->toString()Ljava/lang/String;" ||
			len(scheme.Registers) != 2 || len(host.Registers) != 2 || len(path.Registers) != 2 || len(output.Registers) != 1 ||
			scheme.Registers[1] != directInvokeResultRegister(method, first, scheme) || path.Registers[1] != directInvokeResultRegister(method, last, path) ||
			host.Registers[0] != directInvokeResultRegister(method, scheme, host) || path.Registers[0] != directInvokeResultRegister(method, host, path) ||
			output.Registers[0] != directInvokeResultRegister(method, path, output) {
			continue
		}
		for _, instruction := range method.Instructions {
			if instruction.Line > scheme.Line && instruction.Line < host.Line && instruction.Opcode == "aget-object" && parseDestRegister(instruction.Raw) == host.Registers[1] {
				return first.Line, prefix + "{host:port}" + suffix
			}
		}
	}
	return 0, ""
}

// Publish evaluated constants, never a URL template with an unresolved host.
func validEmbeddedEndpointPlaintext(value string) bool {
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) {
		return false
	}
	return strings.IndexFunc(value, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

func (p *Pipeline) publishEmbeddedEndpointString(analysis *types.FileAnalysis, class *types.SmaliClass, method *types.SmaliMethod, call types.Invoke, value string) {
	if recoveredEndpointStringSource(analysis, value) != nil {
		return
	}
	if len(analysis.RecoveredStrings) >= 64 || len(analysis.RecoveredArtifacts) >= 64 {
		return
	}
	item := newRecoveredArtifact("decoded_string", []byte(value), method.FullSignature(class.Name), 0, 0, boundedPreview(value, 256)).artifact
	item.SourceLine = call.Line
	item.SourceProofKind, item.Status = "static_endpoint_decoder", "decoded"
	item.Reason = "Concrete local hex/XOR decoder result; runtime use remains unverified."
	item.Metadata = map[string]string{"source_path": analysis.Path, "decoder": call.FullSignature(), "algorithm": "hex/repeating-xor-with-reversed-key", "execution": "not executed"}
	analysis.RecoveredArtifacts = append(analysis.RecoveredArtifacts, item)
	present := false
	for _, prior := range analysis.RecoveredStrings {
		present = present || prior == value
	}
	if !present {
		analysis.RecoveredStrings = append(analysis.RecoveredStrings, value)
		p.codeRecoverySummary().DecodedStrings++
	}
	if analysis.Deobfuscation == nil {
		analysis.Deobfuscation = &types.DeobfuscationResult{}
	}
	analysis.Deobfuscation.RecoveredStrings = len(analysis.RecoveredStrings)
	proof := types.DeobfRecoveredValue{Value: value, Source: "static_endpoint_decoder", Proof: fmt.Sprintf("%s at %s:%d; bounded hex/XOR evaluation of a concrete string argument; runtime use unverified", call.FullSignature(), analysis.Path, call.Line)}
	for i := range analysis.Deobfuscation.Methods {
		entry := &analysis.Deobfuscation.Methods[i]
		if entry.ClassName == class.Name && entry.MethodName == method.Name {
			entry.RecoveredValues = append(entry.RecoveredValues, proof)
			return
		}
	}
	analysis.Deobfuscation.Methods = append(analysis.Deobfuscation.Methods, types.DeobfMethod{ClassName: class.Name, MethodName: method.Name, RecoveredValues: []types.DeobfRecoveredValue{proof}})
}

func recoveredEndpointStringSource(analysis *types.FileAnalysis, value string) *types.RecoveredArtifact {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
	for i := range analysis.RecoveredArtifacts {
		item := &analysis.RecoveredArtifacts[i]
		if item.Kind == "decoded_string" && item.SourceProofKind == "static_endpoint_decoder" && item.SHA256 == digest {
			return item
		}
	}
	return nil
}

func classCallsEndpointDecoder(class *types.SmaliClass, decoders map[string]string) bool {
	for _, method := range class.Methods {
		for _, call := range method.Invokes {
			if decoders[devicePostMethodID(call.Class, call.Method, call.Params, call.ReturnType)] != "" {
				return true
			}
		}
	}
	return false
}

func (p *Pipeline) recordAndRescanEmbeddedEndpointPools(ctx context.Context, analysis *types.FileAnalysis, class *types.SmaliClass, decoders map[string]string, job FileJob) {
	first := len(analysis.RecoveredStrings)
	p.recordEmbeddedEndpointPools(analysis, class, decoders)
	if len(analysis.RecoveredStrings) == first {
		return
	}
	all := analysis.RecoveredStrings
	fresh := append([]string(nil), all[first:]...)
	// The surrounding processContent pass already handled prior recoveries.
	// Reuse the established matcher/detector/artifact chain for new values only.
	analysis.RecoveredStrings = fresh
	before := len(analysis.Matches)
	proofByHash := map[string]types.RecoveredArtifact{}
	for _, value := range fresh {
		if proof := recoveredEndpointStringSource(analysis, value); proof != nil {
			for _, payload := range classifyRecoveredText(value, "", 0, 0) {
				proofByHash[payload.artifact.SHA256] = *proof
			}
		}
	}
	p.rescanRecoveredContent(ctx, analysis, job)
	analysis.RecoveredStrings = dedupeStrings(append(all, analysis.RecoveredStrings...))
	for i := before; i < len(analysis.Matches); i++ {
		match := &analysis.Matches[i]
		index := match.Line - 1
		if index < 0 || index >= len(fresh) {
			continue
		}
		proof := recoveredEndpointStringSource(analysis, fresh[index])
		if proof == nil {
			continue
		}
		match.File, match.Line, match.Column, match.Method = analysis.Path, proof.SourceLine, 0, proof.SourceMethod
		_, method, _ := strings.Cut(proof.SourceMethod, "->")
		match.MethodName, _, _ = strings.Cut(method, "(")
		match.ClassName = class.Name
		if match.Metadata == nil {
			match.Metadata = map[string]string{}
		}
		match.Metadata["decoded_string_proof_id"] = proof.ID
		match.Metadata["decoded_string_source"] = "static_endpoint_decoder"
	}
	// The dispatcher sorts artifacts by ID, so identify derived records by
	// hash rather than by their pre-sort slice position.
	for i := range analysis.RecoveredArtifacts {
		artifact := &analysis.RecoveredArtifacts[i]
		if artifact.SourceProofKind != "" {
			continue
		}
		if proof, ok := proofByHash[artifact.SHA256]; ok {
			artifact.SourceLine, artifact.SourceMethod = proof.SourceLine, proof.SourceMethod
			artifact.SourceProofKind, artifact.SourceProofID = "derived_decoded_string", proof.ID
		}
	}
}

func appendEmbeddedEndpointCandidate(analysis *types.FileAnalysis, item types.RecoveredArtifact) {
	for _, prior := range analysis.RecoveredArtifacts {
		if prior.ID == item.ID {
			return
		}
	}
	if len(analysis.RecoveredArtifacts) < 64 {
		analysis.RecoveredArtifacts = append(analysis.RecoveredArtifacts, item)
	}
}
