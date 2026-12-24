package main

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

func renderMachineCodeARMSection(b *strings.Builder, code *types.NativeCodeAnalysis) {
	if code == nil {
		return
	}
	b.WriteString("## ARM instruction analysis (Go)\n\n")
	fmt.Fprintf(b, "- **Coverage**: %s\n- **Functions scanned / skipped**: %d / %d\n- **Decoded / unsupported instructions**: %d / %d\n- **Bytes scanned**: %d\n- **Conditional instructions**: %d\n- **Limit reached**: %t\n- **Truncated instruction bytes**: %t\n\n",
		code.Status, code.Functions, code.SkippedFunctions, code.DecodedInstructions, code.UnknownInstructions,
		code.BytesScanned, code.ConditionalInstructions, code.LimitReached, code.Truncated)
	for _, limitation := range code.Limitations {
		fmt.Fprintf(b, "- %s\n", limitation)
	}
	b.WriteString("\n")
	if len(code.CallSites) == 0 {
		return
	}
	b.WriteString("| Address | File offset | Static target | Syscall ABI / number | Locally recovered arguments |\n|---|---|---|---|---|\n")
	for _, site := range code.CallSites {
		abi := "—"
		if site.Number != nil {
			abi = fmt.Sprintf("%s / %d", site.ABI, *site.Number)
		}
		args := make([]string, len(site.Arguments))
		for i, argument := range site.Arguments {
			args[i] = "?"
			if argument.Known {
				args[i] = fmt.Sprintf("0x%x", argument.Value)
			}
		}
		name := strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ").Replace(site.Name)
		fmt.Fprintf(b, "| 0x%x | 0x%x | %s | %s | %s |\n", site.Address, site.FileOffset, name, abi, strings.Join(args, ", "))
	}
	b.WriteString("\n")
}
