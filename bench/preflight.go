package bench

import (
	"runtime"
	"strconv"
	"testing"

	"github.com/veypi/vbox"
)

func preflightCases() []Case {
	var cases []Case
	for _, platform := range []string{"darwin", "linux", "windows"} {
		for _, size := range tableSizes {
			rules := newNetMatchFixture(size, "miss").rules
			rules.Default = true
			cases = append(cases, Case{
				Group: "preflight", Name: "check_net_" + platform + "_rows_" + strconv.Itoa(size),
				Noise: Stable, BenchTime: "100ms", Fn: checkNetPolicyBenchmark(platform, rules),
			})
		}
	}
	cases = append(cases,
		Case{Group: "preflight", Name: "validate_upstream_proxy", Noise: Stable, Fn: func(b *testing.B) {
			const proxy = "http://user:password@127.0.0.1:8080"
			if err := vbox.ValidateUpstreamProxy(proxy); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				errorSink = vbox.ValidateUpstreamProxy(proxy)
				if errorSink != nil {
					b.Fatal(errorSink)
				}
			}
		}},
		Case{Group: "preflight", Name: "check_fs_grant_target", Noise: Noisy, Requires: []string{"windows-acl"}, BenchTime: "100ms", Fn: func(b *testing.B) {
			if runtime.GOOS != "windows" {
				b.Skip("CheckFSGrantTarget has ACL work only on Windows")
			}
			root := b.TempDir()
			if err := vbox.CheckFSGrantTarget(root); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				errorSink = vbox.CheckFSGrantTarget(root)
				if errorSink != nil {
					b.Fatal(errorSink)
				}
			}
		}},
	)
	return cases
}

func checkNetPolicyBenchmark(platform string, rules vbox.NetRuleSet) func(*testing.B) {
	return func(b *testing.B) {
		landings, err := vbox.CheckNetPolicy(platform, rules)
		if err != nil {
			b.Fatalf("preflight fixture: %v", err)
		}
		if len(landings) != len(rules.Rules) {
			b.Fatalf("landings=%d rules=%d", len(landings), len(rules.Rules))
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			landingsSink, errorSink = vbox.CheckNetPolicy(platform, rules)
			if errorSink != nil {
				b.Fatal(errorSink)
			}
			if len(landingsSink) != len(rules.Rules) {
				b.Fatal("landing count changed")
			}
		}
		reportRows(b, len(rules.Rules))
	}
}
