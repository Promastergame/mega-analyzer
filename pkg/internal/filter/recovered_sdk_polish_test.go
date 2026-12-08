package filter

import "testing"

func TestRPCAndCheckerFrameworkRemainSDKInRecoveredDEX(t *testing.T) {
	f := NewFilter()
	for _, path := range []string{"recovered_code/hash.dex#code/com/google/rpc/BadRequest$1.smali", "recovered_code/hash.dex#code/com/google/rpc/context/AttributeContext$Auth.smali", "recovered_code/hash.dex#code/org/checkerframework/checker/nullness/qual/NonNull.smali"} {
		c := f.ClassifyForPipeline(EmbeddedClassificationPath(path))
		if c.IsAppCode {
			t.Fatalf("SDK promoted to app code: %s / %+v", path, c)
		}
	}
}
