package apkloader

import (
	"reflect"
	"strings"
	"testing"
)

func TestNativeAPIAuditRiskBoundaries(t *testing.T) {
	cases := []struct {
		name       string
		imports    []string
		score      uint32
		assessment string
		findings   int
	}{
		{"unbounded-input", []string{"gets"}, 20, "capability", 1},
		{"potentially-unbounded-output", []string{"strcpy", "strcat", "sprintf", "vsprintf"}, 8, "capability", 4},
		{"temporary-names", []string{"tmpnam", "tmpnam_r", "mktemp", "tempnam"}, 2, "capability", 1},
		{"routine-api-inventory", []string{"memcpy", "memmove", "scanf", "__isoc99_sscanf", "alloca", "MD5_Init", "MD5_Final", "EVP_md5", "SHA1_Init", "EVP_sha1", "DES_set_key", "RC4", "rand", "srand", "random"}, 0, "inventory", 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := &NativeScanReport{}
			scanNativeAPIAudit(report, tc.imports)
			finalizeNativeReport(report)
			if report.Score != tc.score || len(report.Findings) != tc.findings {
				t.Fatalf("score/findings=%d/%d, want %d/%d: %+v", report.Score, len(report.Findings), tc.score, tc.findings, report.Findings)
			}
			for _, finding := range report.Findings {
				if finding.Assessment != tc.assessment || finding.Assessment == "behavior" {
					t.Errorf("import evidence overclaimed: %+v", finding)
				}
				if tc.assessment == "inventory" && (finding.Category != "inventory" || finding.Severity != "info") {
					t.Errorf("routine API became a scored vulnerability: %+v", finding)
				}
				if finding.CWE == nil || !strings.HasPrefix(*finding.CWE, "CWE-") || finding.Remediation == nil || *finding.Remediation == "" {
					t.Errorf("audit metadata missing: %+v", finding)
				}
				if !strings.Contains(finding.Description, "not a confirmed weakness") || !strings.Contains(finding.Evidence, "call sites and arguments are unverified") {
					t.Errorf("import evidence boundary missing: %+v", finding)
				}
			}
		})
	}
}

func TestNativeAPIAuditNormalizesDeduplicatesAndPreservesPrimaryScore(t *testing.T) {
	imports := []string{"MD5_Final@@OPENSSL_3.0.0", "strcpy@GLIBC_2.4", "MD5_Init", "MD5_Init:libcrypto.so", "strcpy", "strcpy:libc.so", "MD5_Final", "tmpnam", "mktemp", "tempnam"}
	reversed := append([]string(nil), imports...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	a := &NativeScanReport{Score: 77, Verdict: "primary-engine-verdict"}
	b := &NativeScanReport{Score: 77, Verdict: "primary-engine-verdict"}
	scanNativeAPIAudit(a, imports)
	scanNativeAPIAudit(b, reversed)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("input ordering changed findings: %+v vs %+v", a.Findings, b.Findings)
	}
	if len(a.Findings) != 3 {
		t.Fatalf("symbol versions or equivalent APIs duplicated risk: %+v", a.Findings)
	}
	scanNativeAPIAudit(a, imports)
	if !reflect.DeepEqual(a, b) || a.Score != 77 || a.Verdict != "primary-engine-verdict" {
		t.Fatal("repeated audit duplicated findings or changed the primary engine's score")
	}
}

func TestNativeAPIAuditDoesNotDuplicateExecutionOrRiskNeutralImports(t *testing.T) {
	// Keep the existing process score and ordinary network/syscall inventory
	// intact. The new audit catalogue must not contain a second rule for them.
	for _, rule := range nativeAPIAuditRules {
		for _, symbol := range rule.symbols {
			for _, existing := range nativeImportRules {
				if symbol == existing.sym {
					t.Errorf("%s duplicates the existing %s import rule", rule.id, symbol)
				}
			}
		}
	}
	for _, execution := range []string{"system", "popen", "execve", "execvp", "fexecve", "execveat"} {
		report := &NativeScanReport{}
		scanNativeImports(report, []string{execution, execution + "@LIBC", "socket", "connect", "syscall", "memfd_create"})
		finalizeNativeReport(report)
		if report.Score != 20 {
			t.Errorf("existing execution/network score changed for %s: %d, %+v", execution, report.Score, report.Findings)
		}
		for _, finding := range report.Findings {
			if strings.HasPrefix(finding.ID, "native-api-") {
				t.Errorf("existing execution/network import audited a second time: %+v", finding)
			}
		}
	}
}

func TestNativeAPIAuditARMELFIntegration(t *testing.T) {
	imports := []string{"gets", "strcpy", "tmpnam", "MD5_Init", "MD5_Final"}
	report, ok := AnalyzeNativeGo(nativeFDExecutionELF(imports, false))
	if !ok || report.TargetArch != "arm" || report.Score != 24 {
		t.Fatalf("ARM import audit not applied with its bounded score: %+v", report)
	}
	for _, id := range []string{"native-api-gets", "native-api-strcpy", "native-api-temporary-name", "native-api-md5"} {
		if !nativeReportHasID(report, id) {
			t.Errorf("missing API audit %s", id)
		}
	}
}

func TestNativeAPIAuditRequiresActualImports(t *testing.T) {
	symbols := []string{"gets", "strcpy", "sprintf", "tmpnam", "MD5_Init", "RC4"}
	defined, ok := AnalyzeNativeGo(nativeFDExecutionELF(symbols, true))
	if !ok || defined.Score != 0 {
		t.Fatalf("defined function names became unsafe API imports: %+v", defined)
	}
	stringsOnly, ok := AnalyzeNativeGo(nativeELFFixture(nil, []byte(strings.Join(symbols, "\x00")+"\x00")))
	if !ok {
		t.Fatal("raw-string ELF fixture not recognized")
	}
	for _, report := range []*NativeScanReport{defined, stringsOnly} {
		for _, finding := range report.Findings {
			if strings.HasPrefix(finding.ID, "native-api-") {
				t.Errorf("unimported API spelling became an audit finding: %+v", finding)
			}
		}
	}

	// Bounded or otherwise ordinary APIs are exact-name negative controls.
	benign, ok := AnalyzeNativeGo(nativeFDExecutionELF([]string{"fgets", "snprintf", "vsnprintf", "__strcpy_chk", "__memcpy_chk", "strcpy_s", "mkstemp", "getrandom", "RAND_bytes", "getenv", "fake_gets", "lowercase_md5_init"}, false))
	if !ok || benign.Score != 0 {
		t.Fatalf("bounded/routine API imports received risk: %+v", benign)
	}
	for _, finding := range benign.Findings {
		if strings.HasPrefix(finding.ID, "native-api-") {
			t.Errorf("a substring matched the exact API catalogue: %+v", finding)
		}
	}
}
