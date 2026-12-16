package bench

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/veypi/vbox"
)

func parseCases() []Case {
	cases := []Case{
		{Group: "compile", Name: "parse_fs_rule", Noise: Stable, Fn: func(b *testing.B) {
			const raw = "!!rw:**/bench/item?/*/**"
			effect, pattern, level, err := vbox.ParseFSRule(raw)
			if err != nil || effect != vbox.EffRW || pattern != "**/bench/item?/*/**" || level != 2 {
				b.Fatalf("unexpected parse: effect=%v pattern=%q level=%d err=%v", effect, pattern, level, err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				effectSink, stringSink, levelSink, errorSink = vbox.ParseFSRule(raw)
				if errorSink != nil {
					b.Fatal(errorSink)
				}
			}
		}},
		{Group: "compile", Name: "parse_net_rule", Noise: Stable, Fn: func(b *testing.B) {
			rule, err := vbox.ParseNetRule("!!allow:*.Example.COM:443")
			if err != nil || !rule.Allow || rule.HostPort != "*.example.com:443" || rule.Level != 2 {
				b.Fatalf("unexpected parse: %+v err=%v", rule, err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				netRuleSink, errorSink = vbox.ParseNetRule("!!allow:*.Example.COM:443")
				if errorSink != nil {
					b.Fatal(errorSink)
				}
			}
		}},
		{Group: "compile", Name: "parse_entry", Noise: Stable, Fn: parseEntryBenchmark(false)},
		{Group: "compile", Name: "parse_rule_entry", Noise: Stable, Fn: parseEntryBenchmark(true)},
	}
	for _, size := range tableSizes {
		fsRaw := rawFSRules(size, false)
		netRaw := rawNetRules(size, false)
		entries := rawNetRules(size, true)
		cases = append(cases,
			Case{Group: "compile", Name: "validate_fs_rows_" + strconv.Itoa(size), Noise: Stable, Fn: validateRulesBenchmark(fsRaw, vbox.ValidateFSRules)},
			Case{Group: "compile", Name: "validate_net_rows_" + strconv.Itoa(size), Noise: Stable, Fn: validateRulesBenchmark(netRaw, vbox.ValidateTargetRules)},
			Case{Group: "compile", Name: "validate_entries_" + strconv.Itoa(size), Noise: Stable, Fn: validateRulesBenchmark(entries, vbox.ValidateEntries)},
		)
	}
	return cases
}

func parseEntryBenchmark(rule bool) func(*testing.B) {
	return func(b *testing.B) {
		input := "user@Example.COM.:443"
		want := "example.com:443"
		if rule {
			input = "*.Example.COM:443"
			want = "*.example.com:443"
		}
		parse := vbox.ParseEntry
		if rule {
			parse = vbox.ParseRuleEntry
		}
		entry, err := parse(input)
		if err != nil || entry.String() != want {
			b.Fatalf("unexpected entry: %q err=%v", entry.String(), err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			entrySink, errorSink = parse(input)
			if errorSink != nil {
				b.Fatal(errorSink)
			}
		}
	}
}

func validateRulesBenchmark(raw []string, validate func([]string) error) func(*testing.B) {
	return func(b *testing.B) {
		if err := validate(raw); err != nil {
			b.Fatalf("invalid fixture: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			errorSink = validate(raw)
			if errorSink != nil {
				b.Fatal(errorSink)
			}
		}
		reportRows(b, len(raw))
	}
}

func rawNetRules(size int, entries bool) []string {
	raw := make([]string, size)
	for i := range raw {
		if entries {
			raw[i] = fmt.Sprintf("node%04d.bench.invalid:443", i)
		} else {
			raw[i] = fmt.Sprintf("allow:node%04d.bench.invalid:443", i)
		}
	}
	return raw
}
