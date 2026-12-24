package rules

import "testing"

func TestAccountManagementDoesNotEstablishCredentialTheft(t *testing.T) {
	e := loadCombosForTest(t)
	ctx := &ConditionContext{
		Permissions: []string{"android.permission.GET_ACCOUNTS", "android.permission.INTERNET", "android.permission.AUTHENTICATE_ACCOUNTS", "android.permission.READ_SYNC_SETTINGS"},
		APICalls:    []string{"AccountManager", "addAccountExplicitly", "setIsSyncable"},
	}
	for _, res := range e.EvaluateAll(ctx) {
		if res.RuleID == "data_exfil_account_theft" {
			if res.FindingKind != "inventory" || res.Severity != "info" || res.Score != 0 {
				t.Fatalf("account keep-alive APIs became theft evidence: %+v", res)
			}
			return
		}
	}
	t.Fatal("account management inventory was lost")
}
