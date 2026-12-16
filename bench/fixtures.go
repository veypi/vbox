package bench

import (
	"fmt"
	"testing"

	"github.com/veypi/vbox"
)

var tableSizes = []int{10, 100, 1000}

func rawFSRules(size int, literal bool) []string {
	raw := make([]string, size)
	for i := range raw {
		pattern := fmt.Sprintf("**/bench/v0/item%04d/**", i)
		if literal {
			pattern = fmt.Sprintf("/bench/v0/item%04d/**", i)
		}
		effect := "rw:"
		if i%11 == 0 {
			effect = "deny:"
		}
		level := ""
		if i%7 == 0 {
			level = "!"
		}
		raw[i] = level + effect + pattern
	}
	return raw
}

func compileFSBenchmark(raw []string) func(*testing.B) {
	return func(b *testing.B) {
		rules, err := vbox.CompileFSRules(raw, vbox.ClassCfg)
		if err != nil {
			b.Fatalf("compile fixture: %v", err)
		}
		if len(rules) != len(raw) {
			b.Fatalf("compile fixture returned %d rules, want %d", len(rules), len(raw))
		}
		for i, rule := range rules {
			effect, _, level, err := vbox.ParseFSRule(raw[i])
			if err != nil {
				b.Fatalf("parse fixture row %d: %v", i, err)
			}
			if rule.Effect != effect || rule.Level != level || rule.Class != vbox.ClassCfg {
				b.Fatalf("compiled rule %d mismatch: %+v", i, rule)
			}
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			rules, err = vbox.CompileFSRules(raw, vbox.ClassCfg)
			if err != nil {
				b.Fatalf("compile: %v", err)
			}
			if len(rules) != len(raw) {
				b.Fatalf("compile returned %d rules, want %d", len(rules), len(raw))
			}
			compiledRuleSink = rules
		}
		reportRows(b, len(raw))
	}
}

type fsMatchFixture struct {
	rules  vbox.FSRuleSet
	target string
	op     vbox.FileOp
	want   vbox.Decision
}

func newFSMatchFixture(size int, position string) fsMatchFixture {
	rules := make([]vbox.Rule, size)
	for i := range rules {
		rules[i] = vbox.Rule{
			Pattern: fmt.Sprintf("/bench/v0/item%04d/**", i),
			Effect:  vbox.EffRW,
			Class:   vbox.ClassCfg,
		}
	}
	matched := -1
	target := "/bench/v0/missing/child.txt"
	if position != "miss" {
		switch position {
		case "first":
			matched = 0
		case "middle":
			matched = (size - 1) / 2
		case "last":
			matched = size - 1
		default:
			panic("unknown FS hit position: " + position)
		}
		target = fmt.Sprintf("/bench/v0/item%04d/child.txt", matched)
	}
	want := vbox.Decision{Matched: -1, Effect: vbox.EffDeny}
	if matched >= 0 {
		want = vbox.Decision{Allow: true, Matched: matched, Effect: vbox.EffRW}
	}
	return fsMatchFixture{
		rules:  vbox.NewFSRuleSet(rules, vbox.EffDeny),
		target: target,
		op:     vbox.OpWrite,
		want:   want,
	}
}

func matchFSBenchmark(fixture fsMatchFixture) func(*testing.B) {
	return func(b *testing.B) {
		requireDecision(b, fixture.rules.MatchPath(fixture.target, fixture.op), fixture.want)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			decisionSink = fixture.rules.MatchPath(fixture.target, fixture.op)
			if decisionSink.Matched != fixture.want.Matched {
				b.Fatalf("matched row %d, want %d", decisionSink.Matched, fixture.want.Matched)
			}
		}
		reportRows(b, len(fixture.rules.Rules))
	}
}

type netMatchFixture struct {
	rules       vbox.NetRuleSet
	target      string
	wantAllow   bool
	wantMatched int
}

func newNetMatchFixture(size int, position string) netMatchFixture {
	rules := make([]vbox.NetRule, size)
	for i := range rules {
		rules[i] = vbox.NetRule{
			HostPort: fmt.Sprintf("node%04d.bench.invalid:443", i),
			Allow:    true,
		}
	}
	matched := -1
	target := "missing.bench.invalid:443"
	if position != "miss" {
		switch position {
		case "first":
			matched = 0
		case "middle":
			matched = (size - 1) / 2
		case "last":
			matched = size - 1
		default:
			panic("unknown net hit position: " + position)
		}
		target = fmt.Sprintf("node%04d.bench.invalid:443", matched)
	}
	return netMatchFixture{
		rules:       vbox.NetRuleSet{Rules: rules},
		target:      target,
		wantAllow:   matched >= 0,
		wantMatched: matched,
	}
}

func matchNetBenchmark(fixture netMatchFixture) func(*testing.B) {
	return func(b *testing.B) {
		allow, matched := fixture.rules.Resolve(fixture.target)
		requireNetDecision(b, allow, matched, fixture.wantMatched, fixture.wantAllow)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			allowSink, matchedSink = fixture.rules.Resolve(fixture.target)
			if matchedSink != fixture.wantMatched {
				b.Fatalf("matched row %d, want %d", matchedSink, fixture.wantMatched)
			}
		}
		reportRows(b, len(fixture.rules.Rules))
	}
}
