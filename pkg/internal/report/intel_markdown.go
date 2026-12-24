package report

import (
	"fmt"
	"strings"
)

func (r *MarkdownRenderer) renderStaticIntelligence(v StaticIntelligenceView) {
	if len(v.IOCs) == 0 && len(v.References) == 0 {
		return
	}
	escape := func(s string) string {
		return strings.NewReplacer("|", "\\|", "\r", " ", "\n", " ", "`", "'").Replace(s)
	}
	fmt.Fprint(r.sb, "## IOC Summary\n\n| Type | Value | Stage | Role |\n|---|---|---|---|\n")
	for _, x := range v.IOCs {
		fmt.Fprintf(r.sb, "| %s | `%s` | %s | %s |\n", escape(x.Type), escape(x.Value), escape(x.Stage), escape(x.Role))
	}
	if len(v.References) > 0 {
		fmt.Fprint(r.sb, r.opts.Language.pick("\n### Context references (excluded from IOC block and CSV/STIX)\n\n", "\n### Контекстные ссылки (исключены из блока IOC и CSV/STIX)\n\n"))
		fmt.Fprint(r.sb, "| Type | Value | Role | Source |\n|---|---|---|---|\n")
		for _, x := range v.References {
			fmt.Fprintf(r.sb, "| %s | `%s` | %s | %s |\n", escape(x.Type), escape(x.Value), escape(x.Role), escape(strings.Join(append([]string{x.Source}, x.RoleEvidence...), "; ")))
		}
	}
	fmt.Fprint(r.sb, "\n### Stage Flow / Capability Matrix\n\n| Stage | Package | Parent | APK signing | Install / Lure | Persistence | Collection | C2 / Exfil | Evasion |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range v.Stages {
		fmt.Fprintf(r.sb, "| %s | %s | %s | %s |", escape(s.ID), escape(s.Package), escape(s.Parent), escape(apkStageSigning(r.opts.Language, s.APKSigning)))
		for _, cell := range s.Capabilities {
			fmt.Fprintf(r.sb, " %s |", escape(strings.Join(cell, "; ")))
		}
		fmt.Fprintln(r.sb)
	}
	if v.Fingerprint.SHA256 != "" {
		fmt.Fprintf(r.sb, "\nStructural fingerprint: `%s`\n", v.Fingerprint.SHA256)
	}
	if v.Reachability != nil {
		fmt.Fprintf(r.sb, "\nManifest reachability: %d / %d methods. %s\n", v.Reachability.Reachable, v.Reachability.Methods, escape(v.Reachability.Limitations))
	}
	fmt.Fprint(r.sb, "\nStatic references and candidate paths; runtime activation is unverified.\n\n")
}
