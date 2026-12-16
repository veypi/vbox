package bench

import (
	"fmt"
	"math"
	"sort"
)

// Comparison is a non-blocking, same-workload comparison of ns/op samples.
type Comparison struct {
	Name            string
	Noise           Noise
	BaselineSamples int
	CurrentSamples  int
	BaselineMedian  float64
	CurrentMedian   float64
	BaselineMADPct  float64
	CurrentMADPct   float64
	DeltaPct        float64
	Status          string
}

// FingerprintDiff lists dimensions that prevent regression attribution.
func FingerprintDiff(baseline, current Environment) []string {
	checks := []struct {
		name string
		a    string
		b    string
	}{
		{"profile", baseline.Profile, current.Profile},
		{"goos", baseline.GOOS, current.GOOS},
		{"goarch", baseline.GOARCH, current.GOARCH},
		{"cpu", baseline.CPU, current.CPU},
		{"os", baseline.OS, current.OS},
		{"go_version", baseline.GoVersion, current.GoVersion},
		{"backend", baseline.Backend, current.Backend},
		{"backend_version", baseline.BackendVersion, current.BackendVersion},
		{"fixture_version", baseline.FixtureVersion, current.FixtureVersion},
	}
	var differences []string
	for _, check := range checks {
		if check.a == "unknown" || check.b == "unknown" {
			differences = append(differences, check.name+" unavailable")
			continue
		}
		if check.a != check.b {
			differences = append(differences, fmt.Sprintf("%s: %q != %q", check.name, check.a, check.b))
		}
	}
	return differences
}

// CompareReports compares the union of cases. Positive delta means slower.
func CompareReports(baseline, current Report, thresholdPct, maxMADPct float64, compatible bool) []Comparison {
	baselineCases := make(map[string]CaseResult)
	currentCases := make(map[string]CaseResult)
	for _, c := range baseline.Cases {
		baselineCases[c.Group+"/"+c.Name] = c
	}
	for _, c := range current.Cases {
		currentCases[c.Group+"/"+c.Name] = c
	}
	names := make(map[string]bool)
	for name := range baselineCases {
		names[name] = true
	}
	for name := range currentCases {
		names[name] = true
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	comparisons := make([]Comparison, 0, len(ordered))
	for _, name := range ordered {
		base, hasBase := baselineCases[name]
		cur, hasCurrent := currentCases[name]
		comparison := Comparison{Name: name, Noise: base.Noise}
		if comparison.Noise == "" {
			comparison.Noise = cur.Noise
		}
		switch {
		case !hasBase:
			comparison.Noise = cur.Noise
			comparison.Status = "missing-baseline"
			comparison.CurrentSamples = len(cur.Samples)
			comparisons = append(comparisons, comparison)
			continue
		case !hasCurrent:
			comparison.Status = "missing-current"
			comparison.BaselineSamples = len(base.Samples)
			comparisons = append(comparisons, comparison)
			continue
		}
		if base.Skip != "" || cur.Skip != "" {
			comparison.Status = "skipped"
			comparison.BaselineSamples = len(base.Samples)
			comparison.CurrentSamples = len(cur.Samples)
			comparisons = append(comparisons, comparison)
			continue
		}
		baseNS := sampleValues(base.Samples, func(s Sample) float64 { return s.NsPerOp })
		currentNS := sampleValues(cur.Samples, func(s Sample) float64 { return s.NsPerOp })
		comparison.BaselineSamples = len(baseNS)
		comparison.CurrentSamples = len(currentNS)
		comparison.BaselineMedian = Median(baseNS)
		comparison.CurrentMedian = Median(currentNS)
		comparison.BaselineMADPct = madPercent(baseNS)
		comparison.CurrentMADPct = madPercent(currentNS)
		if comparison.BaselineMedian != 0 {
			comparison.DeltaPct = (comparison.CurrentMedian - comparison.BaselineMedian) / comparison.BaselineMedian * 100
		}
		if comparison.Noise == Noisy {
			comparisons = append(comparisons, comparison)
			continue
		}
		switch {
		case len(baseNS) < 5 || len(currentNS) < 5:
			comparison.Status = "insufficient-samples"
		case comparison.BaselineMedian == 0:
			comparison.Status = "zero-baseline"
		case comparison.BaselineMADPct > maxMADPct || comparison.CurrentMADPct > maxMADPct:
			comparison.Status = "high-dispersion"
		case !compatible:
			comparison.Status = "fingerprint-mismatch"
		case math.Abs(comparison.DeltaPct) > thresholdPct:
			if comparison.DeltaPct > 0 {
				comparison.Status = "REGRESSION"
			} else {
				comparison.Status = "IMPROVEMENT"
			}
		}
		comparisons = append(comparisons, comparison)
	}
	return comparisons
}

func madPercent(values []float64) float64 {
	median := Median(values)
	if median == 0 {
		return 0
	}
	return MAD(values) / math.Abs(median) * 100
}
