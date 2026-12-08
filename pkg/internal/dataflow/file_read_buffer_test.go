package dataflow

import (
	"context"
	"testing"
)

func TestFileReadTaintsOutputBufferNotByteCount(t *testing.T) {
	for _, buffer := range []bool{false, true} {
		p := NewProgram(DefaultConfig())
		body := []string{
			`const/16 v0, 128`, `new-array v1, v0, [B`,
			`invoke-virtual {p0, v1}, Ljava/io/FileInputStream;->read([B)I`, `move-result v2`,
		}
		if buffer {
			body = append(body, `invoke-static {v1}, Ljava/nio/ByteBuffer;->wrap([B)Ljava/nio/ByteBuffer;`, `move-result-object v3`,
				`invoke-direct {v4, v3, v5}, Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V`)
		} else {
			body = append(body, `invoke-static {v2}, Ljava/lang/String;->valueOf(I)Ljava/lang/String;`, `move-result-object v3`,
				`invoke-direct {v4, v3}, Ljava/io/FileInputStream;-><init>(Ljava/lang/String;)V`)
		}
		body = append(body, `return-void`)
		addMethod(p, "Lapp/Loader;", "load", "Ljava/io/FileInputStream;", "V", true, body...)
		result := p.Analyze(context.Background())
		if buffer && (len(result.Findings) != 1 || result.Findings[0].Category != "dynamic_code_loading") {
			t.Fatalf("file buffer loading lost: %+v", result)
		}
		if !buffer && len(result.Findings) != 0 {
			t.Fatalf("read count became file contents: %+v", result.Findings)
		}
	}
}
