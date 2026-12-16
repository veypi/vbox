package bench

import "testing"

func comparisonEnvironment() Environment {
	return Environment{
		Profile: "test-host", GOOS: "darwin", GOARCH: "arm64", CPU: "Test CPU", OS: "Test OS",
		GoVersion: "go-test", Backend: "seatbelt", FixtureVersion: "test-v1",
	}
}

func comparisonReport(samples int, value float64, noise Noise) Report {
	series := make([]Sample, samples)
	for i := range series {
		series[i] = Sample{N: 1, NsPerOp: value}
	}
	return Report{
		Schema: SchemaVersion, Environment: comparisonEnvironment(),
		Cases: []CaseResult{{Group: "match-fs", Name: "case", Noise: noise, Samples: series}},
	}
}

func TestCompareReports(t *testing.T) {
	baseline := comparisonReport(5, 100, Stable)
	current := comparisonReport(5, 130, Stable)
	comparisons := CompareReports(baseline, current, 20, 10, true)
	if len(comparisons) != 1 || comparisons[0].Status != "REGRESSION" || comparisons[0].DeltaPct != 30 {
		t.Fatalf("unexpected comparison: %+v", comparisons)
	}
}

func TestCompareReportsGuards(t *testing.T) {
	baseline := comparisonReport(3, 100, Stable)
	current := comparisonReport(3, 130, Stable)
	if got := CompareReports(baseline, current, 20, 10, true)[0].Status; got != "insufficient-samples" {
		t.Fatalf("status=%q", got)
	}
	baseline = comparisonReport(5, 100, Noisy)
	current = comparisonReport(5, 200, Noisy)
	if got := CompareReports(baseline, current, 20, 10, true)[0].Status; got != "" {
		t.Fatalf("noisy status=%q", got)
	}
	baseline = comparisonReport(5, 100, Stable)
	current = comparisonReport(5, 130, Stable)
	current.Environment.CPU = "Other CPU"
	if got := CompareReports(baseline, current, 20, 10, false)[0].Status; got != "fingerprint-mismatch" {
		t.Fatalf("mismatch status=%q", got)
	}
	baseline.Cases[0].Skip = "no backend"
	baseline.Cases[0].Samples = nil
	current = comparisonReport(5, 100, Stable)
	if got := CompareReports(baseline, current, 20, 10, true)[0].Status; got != "skipped" {
		t.Fatalf("skip status=%q", got)
	}
}

func TestFingerprintDiff(t *testing.T) {
	baseline := comparisonEnvironment()
	current := comparisonEnvironment()
	if differences := FingerprintDiff(baseline, current); len(differences) != 0 {
		t.Fatalf("differences=%v", differences)
	}
	current.Backend = "bwrap"
	if differences := FingerprintDiff(baseline, current); len(differences) != 1 {
		t.Fatalf("differences=%v", differences)
	}
}
