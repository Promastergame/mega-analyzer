package main

import "testing"

func TestRemovedDecisionAIOptionsAreRejected(t *testing.T) {
	t.Setenv("MEGA_DECISION_AI_URL", "http://127.0.0.1:1")
	if _, err := NewCLIParser().Parse([]string{"-t", "demo/vulnerable-app"}); err != nil {
		t.Fatalf("old environment variable interferes: %v", err)
	}
	for _, flag := range []string{"-decision-ai-url", "-decision-ai-input", "-decision-ai-images"} {
		if _, err := NewCLIParser().Parse([]string{flag, "value"}); err == nil {
			t.Errorf("obsolete flag %s accepted", flag)
		}
	}
}
