package bench

import (
	"errors"
	"testing"

	"github.com/veypi/vbox"
)

func matchExtraCases() []Case {
	cases := []Case{
		{Group: "match-fs", Name: "pattern_literal", Noise: Stable, Fn: matchPatternBenchmark("/bench/root/item", "/bench/root/item/child", true)},
		{Group: "match-fs", Name: "pattern_segment_star", Noise: Stable, Fn: matchPatternBenchmark("/bench/*/item?", "/bench/root/item1", true)},
		{Group: "match-fs", Name: "pattern_cross_depth", Noise: Stable, Fn: matchPatternBenchmark("/bench/**/item?", "/bench/a/b/c/item1", true)},
		{Group: "match-fs", Name: "pattern_miss", Noise: Stable, Fn: matchPatternBenchmark("/bench/**/item?", "/bench/a/b/c/other", false)},
	}
	for _, operation := range []string{"match", "nofollow", "resolve"} {
		cases = append(cases, Case{
			Group: "match-fs", Name: operation + "_canonical_rows_100", Noise: Noisy, BenchTime: "100ms",
			Fn: canonicalMatchBenchmark(operation),
		})
	}
	cases = append(cases,
		Case{Group: "match-fs", Name: "dynamic_handled", Noise: Stable, Fn: dynamicMatchBenchmark(true)},
		Case{Group: "match-fs", Name: "dynamic_unhandled", Noise: Stable, Fn: dynamicMatchBenchmark(false)},
		Case{Group: "match-fs", Name: "snapshot_error", Noise: Stable, Fn: func(b *testing.B) {
			rules := vbox.FSRuleSet{DefaultWrite: vbox.EffDeny, Err: errors.New("fixture snapshot error")}
			want := vbox.Decision{Matched: -1, Effect: vbox.EffDeny, Reason: "fixture snapshot error"}
			requireDecision(b, rules.MatchPath("/bench/file", vbox.OpRead), want)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				decisionSink = rules.MatchPath("/bench/file", vbox.OpRead)
				if decisionSink.Allow {
					b.Fatal("snapshot error was not fail-closed")
				}
			}
		}},
		Case{Group: "match-net", Name: "entry_wildcard", Noise: Stable, Fn: entryMatchBenchmark("*.example.com:443", "api.example.com:443", true)},
		Case{Group: "match-net", Name: "entry_wildcard_base_miss", Noise: Stable, Fn: entryMatchBenchmark("*.example.com:443", "example.com:443", false)},
		Case{Group: "match-net", Name: "entry_port_intersection", Noise: Stable, Fn: entryMatchBenchmark("example.com:*", "example.com:443", true)},
		Case{Group: "match-net", Name: "resolve_invalid", Noise: Stable, Fn: func(b *testing.B) {
			rules := newNetMatchFixture(10, "last").rules
			allow, matched := rules.Resolve("invalid target")
			requireNetDecision(b, allow, matched, -1, false)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				allowSink, matchedSink = rules.Resolve("invalid target")
				if allowSink || matchedSink != -1 {
					b.Fatal("invalid target was not fail-closed")
				}
			}
		}},
	)
	return cases
}

func matchPatternBenchmark(pattern, path string, want bool) func(*testing.B) {
	return func(b *testing.B) {
		if got := vbox.MatchPattern(pattern, path); got != want {
			b.Fatalf("match=%v want=%v", got, want)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			allowSink = vbox.MatchPattern(pattern, path)
			if allowSink != want {
				b.Fatal("match result changed")
			}
		}
	}
}

func canonicalMatchBenchmark(operation string) func(*testing.B) {
	return func(b *testing.B) {
		fixture := newFSMatchFixture(100, "last")
		match := func() vbox.Decision {
			switch operation {
			case "match":
				return fixture.rules.Match(fixture.target, fixture.op)
			case "nofollow":
				return fixture.rules.MatchNoFollow(fixture.target, fixture.op)
			case "resolve":
				return fixture.rules.Resolve(fixture.target)
			default:
				panic("unknown canonical match operation: " + operation)
			}
		}
		requireDecision(b, match(), fixture.want)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			decisionSink = match()
			if decisionSink.Matched != fixture.want.Matched {
				b.Fatal("matched row changed")
			}
		}
		reportRows(b, len(fixture.rules.Rules))
	}
}

func dynamicMatchBenchmark(handled bool) func(*testing.B) {
	return func(b *testing.B) {
		fixture := newFSMatchFixture(10, "last")
		fixture.rules.Rules[fixture.want.Matched].Resolve = func(string, vbox.FileOp) vbox.Resolution {
			return vbox.Resolution{Effect: vbox.EffDeny, Reason: "dynamic", Handled: handled}
		}
		want := fixture.want
		if handled {
			want.Allow = false
			want.Effect = vbox.EffDeny
			want.Reason = "dynamic"
		}
		requireDecision(b, fixture.rules.MatchPath(fixture.target, fixture.op), want)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			decisionSink = fixture.rules.MatchPath(fixture.target, fixture.op)
			if decisionSink.Effect != want.Effect {
				b.Fatal("dynamic result changed")
			}
		}
		reportRows(b, len(fixture.rules.Rules))
	}
}

func entryMatchBenchmark(rule, target string, want bool) func(*testing.B) {
	return func(b *testing.B) {
		r, err := vbox.ParseRuleEntry(rule)
		if err != nil {
			b.Fatal(err)
		}
		q, err := vbox.ParseEntry(target)
		if err != nil {
			b.Fatal(err)
		}
		if got := vbox.EntryMatch(r, q); got != want {
			b.Fatalf("match=%v want=%v", got, want)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			allowSink = vbox.EntryMatch(r, q)
			if allowSink != want {
				b.Fatal("entry result changed")
			}
		}
	}
}
