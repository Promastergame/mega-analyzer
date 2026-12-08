package main

import "testing"

func TestSkipGNNDatasetDoesNotDisableInference(t *testing.T) {
	opts, err := NewCLIParser().Parse([]string{"-t", "app.apk", "-skip-gnn-dataset"})
	if err != nil {
		t.Fatal(err)
	}
	if !opts.SkipGNNDataset || opts.SkipGNN {
		t.Fatalf("dataset opt-out changed inference: %+v", opts)
	}
}
