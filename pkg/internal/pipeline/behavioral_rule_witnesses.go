package pipeline

import (
	"fmt"
	"net/url"
	"strings"

	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

// Co-occurring View/WebView APIs and ad-domain strings do not prove a hidden
// browser. Require a resolved hidden state and an ad URL on the SAME object in
// one basic block; branches and unsupported mutations discard the proof.
func hiddenAdvertisingWebViewWitness(method *types.SmaliMethod, path, class string) (rules.EvidenceSource, bool) {
	if method == nil || !behaviorMethodCalls(method, "loadUrl") {
		return rules.EvidenceSource{}, false
	}
	type viewState struct{ hidden string }
	type layoutState struct{ zero bool }
	views := map[string]*viewState{}
	layouts := map[string]*layoutState{}
	values := newControlLiterals()
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if controlBlockBoundary(line) {
			clear(views)
			clear(layouts)
			values.step(line)
			continue
		}
		if line == "" || strings.HasPrefix(line, ".") {
			continue
		}
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok {
				clear(views)
				clear(layouts)
				continue
			}
			regs := call.registers
			owner := serviceClassDescriptor(call.classDesc)
			site := fmt.Sprintf("%d: %s", method.LineStart+offset, line)
			viewCall := owner == "android/view/View" || owner == "android/webkit/WebView"
			switch {
			case viewCall && call.method == "setVisibility" && len(regs) == 2 && strings.HasSuffix(call.raw, "->setVisibility(I)V"):
				state := views[regs[0]]
				if state == nil {
					state = &viewState{}
					views[regs[0]] = state
				}
				state.hidden = ""
				if visibility, known := values.ints[regs[1]]; known && (visibility == 4 || visibility == 8) {
					state.hidden = site + fmt.Sprintf("; resolved visibility=%d", visibility)
				}
			case strings.HasSuffix(owner, "LayoutParams") && call.method == "<init>" && len(regs) == 3 && strings.HasSuffix(call.raw, "-><init>(II)V"):
				width, wk := values.ints[regs[1]]
				height, hk := values.ints[regs[2]]
				state := layouts[regs[0]]
				if state == nil {
					state = &layoutState{}
					layouts[regs[0]] = state
				}
				state.zero = wk && hk && width == 0 && height == 0
			case viewCall && call.method == "setLayoutParams" && len(regs) == 2:
				state := views[regs[0]]
				if state == nil {
					state = &viewState{}
					views[regs[0]] = state
				}
				state.hidden = ""
				if layout := layouts[regs[1]]; layout != nil && layout.zero {
					state.hidden = site + "; resolved width=0, height=0"
				}
			case owner == "android/webkit/WebView" && call.method == "loadUrl" && len(regs) >= 2:
				if state := views[regs[0]]; state != nil && state.hidden != "" && advertisingURL(values.strings[regs[1]]) {
					return rules.EvidenceSource{File: path, Line: method.LineStart + offset, Class: class, Method: method.Name, Snippet: state.hidden + "\n" + site + "\nResolved URL: " + values.strings[regs[1]]}, true
				}
			default:
				clear(layouts)
				for _, state := range views {
					state.hidden = ""
				}
			}
			continue
		}
		if ratNonWritingInstruction(line) {
			if strings.HasPrefix(line, "iput") && (strings.Contains(line, "->width:I") || strings.Contains(line, "->height:I")) {
				clear(layouts)
				for _, state := range views {
					state.hidden = ""
				}
			}
			continue
		}
		if dest := parseDestRegister(line); dest != "" {
			var source *viewState
			var layout *layoutState
			if strings.HasPrefix(line, "move-object") && !strings.HasPrefix(line, "move-result") {
				parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
				if len(parts) == 3 {
					source, layout = views[parts[2]], layouts[parts[2]]
				}
			}
			delete(views, dest)
			delete(layouts, dest)
			if source != nil {
				views[dest] = source
			}
			if strings.HasPrefix(line, "new-instance ") && strings.Contains(line, "LayoutParams;") {
				layout = &layoutState{}
			}
			if layout != nil {
				layouts[dest] = layout
			}
		}
		values.step(line)
	}
	return rules.EvidenceSource{}, false
}

func advertisingURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	for _, domain := range []string{"doubleclick.net", "googlesyndication.com", "applovin.com", "applovin.net", "unityads.unity3d.com", "inmobi.com"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

// Prove that file-read bytes, not the read count or an unrelated buffer,
// reach an output stream obtained from an HTTP connection.
func fileNetworkUploadWitness(method *types.SmaliMethod, path, class string) (rules.EvidenceSource, bool) {
	if method == nil || !behaviorMethodCalls(method, "getOutputStream") || !behaviorMethodCalls(method, "read") {
		return rules.EvidenceSource{}, false
	}
	streams := map[string]string{}
	buffers := map[string]string{}
	pending := ""
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if controlBlockBoundary(line) {
			clear(streams)
			clear(buffers)
			pending = ""
			continue
		}
		if line == "" || strings.HasPrefix(line, ".") {
			continue
		}
		if strings.HasPrefix(line, "fill-array-data ") {
			// This mutates an array rather than rebinding its register. An
			// alias may still point to the overwritten buffer.
			clear(buffers)
			pending = ""
			continue
		}
		if strings.HasPrefix(line, "invoke-") {
			pending = ""
			call, ok := parseCryptoInvoke(line)
			if !ok {
				clear(streams)
				clear(buffers)
				continue
			}
			regs := call.registers
			owner := serviceClassDescriptor(call.classDesc)
			site := fmt.Sprintf("%d: %s", method.LineStart+offset, line)
			switch {
			case (owner == "java/net/HttpURLConnection" || owner == "javax/net/ssl/HttpsURLConnection" || owner == "java/net/URLConnection") && call.method == "getOutputStream" && len(regs) == 1 && strings.HasSuffix(call.raw, "->getOutputStream()Ljava/io/OutputStream;"):
				pending = site
			case (owner == "java/io/BufferedOutputStream" || owner == "java/io/DataOutputStream") && call.method == "<init>" && len(regs) == 2 && strings.HasSuffix(call.raw, "-><init>(Ljava/io/OutputStream;)V"):
				streams[regs[0]] = streams[regs[1]]
			case owner == "java/io/FileInputStream" && call.method == "read" && len(regs) >= 2 && (strings.HasSuffix(call.raw, "->read([B)I") || strings.HasSuffix(call.raw, "->read([BII)I")):
				buffers[regs[1]] = site
			case (owner == "java/io/OutputStream" || owner == "java/io/BufferedOutputStream" || owner == "java/io/DataOutputStream") && call.method == "write" && len(regs) >= 2 && (strings.HasSuffix(call.raw, "->write([B)V") || strings.HasSuffix(call.raw, "->write([BII)V")):
				if input, output := buffers[regs[1]], streams[regs[0]]; input != "" && output != "" {
					return rules.EvidenceSource{File: path, Line: method.LineStart + offset, Class: class, Method: method.Name, Snippet: input + "\n" + output + "\n" + site}, true
				}
			default:
				// An opaque callee may mutate an alias of a retained buffer or
				// stream; discard all provenance instead of retaining a stale
				// proof through another register.
				clear(buffers)
				clear(streams)
			}
			continue
		}
		if ratNonWritingInstruction(line) {
			if strings.HasPrefix(line, "aput") {
				clear(buffers)
			}
			continue
		}
		dest := parseDestRegister(line)
		if dest == "" {
			pending = ""
			continue
		}
		stream, buffer := "", ""
		if strings.HasPrefix(line, "move-result-object ") {
			stream = pending
		} else if strings.HasPrefix(line, "move-object") {
			parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
			if len(parts) == 3 {
				stream, buffer = streams[parts[2]], buffers[parts[2]]
			}
		}
		delete(streams, dest)
		delete(buffers, dest)
		if stream != "" {
			streams[dest] = stream
		}
		if buffer != "" {
			buffers[dest] = buffer
		}
		pending = ""
	}
	return rules.EvidenceSource{}, false
}

func behaviorMethodCalls(method *types.SmaliMethod, name string) bool {
	// Synthetic callers may omit the parsed invoke index.
	if len(method.Invokes) == 0 {
		return true
	}
	for _, call := range method.Invokes {
		if call.Method == name {
			return true
		}
	}
	return false
}
