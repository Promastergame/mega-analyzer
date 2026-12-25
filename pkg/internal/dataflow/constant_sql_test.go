package dataflow

import (
	"context"
	"testing"
)

func TestRawQuerySelectionArgsDoNotTaintConstantSQL(t *testing.T) {
	for _, taintedSQL := range []bool{false, true} {
		p := NewProgram(DefaultConfig())
		body := []string{`invoke-virtual {p0}, Landroid/telephony/SmsMessage;->getDisplayMessageBody()Ljava/lang/String;`, `move-result-object v0`,
			`filled-new-array {v0}, [Ljava/lang/String;`, `move-result-object v2`}
		if taintedSQL {
			body = append(body, `move-object v1, v0`)
		} else {
			body = append(body, `const-string v1, "SELECT uuid FROM sms WHERE body=?"`)
		}
		body = append(body, `invoke-virtual {v9, v1, v2}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;`, `move-result-object v1`, `return-void`,
			`.array-data 13`, `0x0`, `.end array-data`)
		addMethod(p, "Lapp/Outbox;", "query", "Landroid/telephony/SmsMessage;", "V", true, body...)
		r := p.Analyze(context.Background())
		found := false
		for _, f := range r.Findings {
			found = found || f.Category == "sql_injection"
		}
		if found != taintedSQL {
			t.Fatalf("SQL taint=%v findings=%+v", taintedSQL, r.Findings)
		}
	}
}

func TestConstantSQLProofDoesNotCrossBranchLabel(t *testing.T) {
	m := methodData{Body: []string{`const-string v1, "SELECT ?"`, `:join`, `invoke-virtual {v9, v1, v2}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;`}}
	if (&sliceState{}).localConstantSQL(m, 1, "v1") {
		t.Fatal("literal proof crossed a possible alternate branch entry")
	}
}
