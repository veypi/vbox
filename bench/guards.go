package bench

import (
	"testing"

	"github.com/veypi/vbox"
)

var (
	compiledRuleSink []vbox.Rule
	decisionSink     vbox.Decision
	allowSink        bool
	matchedSink      int
	effectSink       vbox.Effect
	levelSink        uint8
	stringSink       string
	stringsSink      []string
	netRuleSink      vbox.NetRule
	entrySink        vbox.Entry
	landingsSink     []vbox.NetRowLanding
	errorSink        error
)

type testingT interface {
	Helper()
	Fatalf(format string, args ...any)
}

func requireDecision(t testingT, got, want vbox.Decision) {
	t.Helper()
	if got.Allow != want.Allow || got.Matched != want.Matched ||
		got.Effect != want.Effect || got.Level != want.Level || got.Reason != want.Reason {
		t.Fatalf("decision mismatch: got %+v, want %+v", got, want)
	}
}

func requireNetDecision(t testingT, gotAllow bool, gotMatched, wantMatched int, wantAllow bool) {
	t.Helper()
	if gotAllow != wantAllow || gotMatched != wantMatched {
		t.Fatalf("net decision mismatch: got (allow=%v matched=%d), want (allow=%v matched=%d)",
			gotAllow, gotMatched, wantAllow, wantMatched)
	}
}

func reportRows(b *testing.B, rows int) {
	b.Helper()
	if b.N > 0 && rows > 0 {
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/(float64(b.N)*float64(rows)), "ns/row")
	}
}
