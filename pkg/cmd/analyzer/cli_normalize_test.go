package main

import (
	"flag"
	"reflect"
	"testing"
)

func TestNormalizeArgsGCPercent(t *testing.T) {
	newFS := func() *flag.FlagSet {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		var gc int
		var report string
		fs.IntVar(&gc, "gc-percent", 0, "")
		fs.StringVar(&report, "report", "", "")
		return fs
	}

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"bare at end", []string{"app.apk", "-report", "all", "--gc-percent"},
			[]string{"-report", "all", "--gc-percent=200", "app.apk"}},
		{"explicit value", []string{"app.apk", "--gc-percent", "400"},
			[]string{"--gc-percent", "400", "app.apk"}},
		{"equals value", []string{"app.apk", "--gc-percent=300"},
			[]string{"--gc-percent=300", "app.apk"}},
		{"bare before flag", []string{"--gc-percent", "-report", "all", "app.apk"},
			[]string{"--gc-percent=200", "-report", "all", "app.apk"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeArgs(tc.args, newFS())
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("normalizeArgs(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}
