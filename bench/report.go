package bench

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	SchemaVersion  = "vbox-bench/v1"
	FixtureVersion = "p0-v1"
)

// Environment identifies the conditions under which absolute numbers are meaningful.
type Environment struct {
	Profile        string `json:"profile"`
	GOOS           string `json:"goos"`
	GOARCH         string `json:"goarch"`
	CPU            string `json:"cpu"`
	OS             string `json:"os"`
	GoVersion      string `json:"go_version"`
	VboxVersion    string `json:"vbox_version"`
	VboxRevision   string `json:"vbox_revision"`
	VboxDirty      bool   `json:"vbox_dirty"`
	Backend        string `json:"backend"`
	BackendVersion string `json:"backend_version,omitempty"`
	FixtureVersion string `json:"fixture_version"`
}

// Sample is one native Go benchmark result. DurationNS is derived from N and ns/op.
type Sample struct {
	Name        string             `json:"name"`
	N           int                `json:"n"`
	DurationNS  int64              `json:"duration_ns"`
	NsPerOp     float64            `json:"ns_per_op"`
	BytesPerOp  int64              `json:"bytes_per_op"`
	AllocsPerOp int64              `json:"allocs_per_op"`
	BPerSec     float64            `json:"bytes_per_second,omitempty"`
	Extra       map[string]float64 `json:"extra,omitempty"`
}

// CaseResult preserves every sample rather than only a summary statistic.
type CaseResult struct {
	Group   string   `json:"group"`
	Name    string   `json:"name"`
	Noise   Noise    `json:"noise"`
	Samples []Sample `json:"samples,omitempty"`
	Skip    string   `json:"skip,omitempty"`
}

// Report is the stable JSON schema for later same-environment comparisons.
type Report struct {
	Schema      string       `json:"schema"`
	CreatedAt   time.Time    `json:"created_at"`
	Environment Environment  `json:"environment"`
	Cases       []CaseResult `json:"cases"`
	RawFile     string       `json:"raw_file"`
}

var benchmarkProcsSuffix = regexp.MustCompile(`-[0-9]+$`)

// ParseBenchmarkOutput parses Go's native benchmark text without changing its semantics.
func ParseBenchmarkOutput(output string) (cpu string, samples []Sample, skip string, err error) {
	scanner := bufio.NewScanner(strings.NewReader(output))
	skipping := false
	var diagnostics []string
	var skipLines []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "cpu:") {
			cpu = strings.TrimSpace(strings.TrimPrefix(line, "cpu:"))
		}
		if !skipping && strings.Contains(line, ".go:") {
			diagnostics = append(diagnostics, line)
			continue
		}
		if strings.Contains(line, "--- SKIP:") {
			skipping = true
			skipLines = append(skipLines, diagnostics...)
			continue
		}
		if skipping && line != "" && line != "PASS" && !strings.HasPrefix(line, "ok") && !strings.HasPrefix(line, "Benchmark") {
			skipLines = append(skipLines, line)
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasPrefix(fields[0], "Benchmark") {
			continue
		}
		n, parseErr := strconv.Atoi(fields[1])
		if parseErr != nil {
			continue
		}
		sample := Sample{Name: benchmarkProcsSuffix.ReplaceAllString(fields[0], ""), N: n}
		valid := false
		for i := 2; i+1 < len(fields); i += 2 {
			value, valueErr := strconv.ParseFloat(fields[i], 64)
			if valueErr != nil {
				return "", nil, "", fmt.Errorf("parse benchmark metric %q: %w", fields[i], valueErr)
			}
			unit := fields[i+1]
			switch unit {
			case "ns/op":
				sample.NsPerOp = value
				valid = true
			case "B/op":
				sample.BytesPerOp = int64(value)
			case "allocs/op":
				sample.AllocsPerOp = int64(value)
			case "MB/s":
				sample.BPerSec = value * 1e6
			default:
				if sample.Extra == nil {
					sample.Extra = make(map[string]float64)
				}
				sample.Extra[unit] = value
			}
		}
		if valid {
			sample.DurationNS = int64(math.Round(sample.NsPerOp * float64(sample.N)))
			samples = append(samples, sample)
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return "", nil, "", scanErr
	}
	return cpu, samples, strings.Join(skipLines, "\n"), nil
}

// Median returns the median of a copy; the input order is preserved.
func Median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	middle := len(ordered) / 2
	if len(ordered)%2 == 1 {
		return ordered[middle]
	}
	return (ordered[middle-1] + ordered[middle]) / 2
}

// MAD returns the median absolute deviation from the median.
func MAD(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	median := Median(values)
	deviations := make([]float64, len(values))
	for i, value := range values {
		deviations[i] = math.Abs(value - median)
	}
	return Median(deviations)
}

// WriteReports writes timestamped artifacts and refreshes latest.* convenience copies.
func WriteReports(report Report, raw, outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	stamp := report.CreatedAt.UTC().Format("20060102T150405.000000000Z")
	base := fmt.Sprintf("%s-%s-%s", stamp, report.Environment.GOOS, report.Environment.GOARCH)
	report.RawFile = base + ".txt"
	jsonData, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	jsonData = append(jsonData, '\n')
	files := map[string][]byte{
		base + ".txt":  []byte(raw),
		base + ".json": jsonData,
		base + ".md":   []byte(renderMarkdown(report)),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(outDir, name), data, 0o644); err != nil {
			return "", err
		}
		ext := filepath.Ext(name)
		if err := os.WriteFile(filepath.Join(outDir, "latest"+ext), data, 0o644); err != nil {
			return "", err
		}
	}
	return filepath.Join(outDir, base), nil
}

func renderMarkdown(report Report) string {
	var b strings.Builder
	b.WriteString("# vbox benchmark report\n\n")
	b.WriteString("Created: " + report.CreatedAt.UTC().Format(time.RFC3339Nano) + "\n\n")
	b.WriteString("## Environment\n\n")
	b.WriteString("| Field | Value |\n| --- | --- |\n")
	environment := [][2]string{
		{"Profile", report.Environment.Profile},
		{"Platform", report.Environment.GOOS + "/" + report.Environment.GOARCH},
		{"CPU", report.Environment.CPU},
		{"OS", report.Environment.OS},
		{"Go", report.Environment.GoVersion},
		{"vbox", report.Environment.VboxVersion},
		{"Revision", report.Environment.VboxRevision},
		{"Dirty", strconv.FormatBool(report.Environment.VboxDirty)},
		{"Backend", report.Environment.Backend},
		{"Fixture", report.Environment.FixtureVersion},
	}
	for _, row := range environment {
		b.WriteString("| " + row[0] + " | " + strings.ReplaceAll(row[1], "|", "\\|") + " |\n")
	}
	b.WriteString("\n## Results\n\n")
	b.WriteString("| Case | Noise | Samples | Median ns/op | MAD ns/op | Median B/op | Median allocs/op | Median B/s |\n")
	b.WriteString("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, c := range report.Cases {
		if len(c.Samples) == 0 {
			continue
		}
		ns := sampleValues(c.Samples, func(s Sample) float64 { return s.NsPerOp })
		bytes := sampleValues(c.Samples, func(s Sample) float64 { return float64(s.BytesPerOp) })
		allocs := sampleValues(c.Samples, func(s Sample) float64 { return float64(s.AllocsPerOp) })
		throughput := sampleValues(c.Samples, func(s Sample) float64 { return s.BPerSec })
		fmt.Fprintf(&b, "| %s/%s | %s | %d | %.3f | %.3f | %.0f | %.0f | %.0f |\n",
			c.Group, c.Name, c.Noise, len(c.Samples), Median(ns), MAD(ns), Median(bytes), Median(allocs), Median(throughput))
	}
	b.WriteString("\n## Skips\n\n")
	hasSkip := false
	for _, c := range report.Cases {
		if c.Skip != "" {
			hasSkip = true
			fmt.Fprintf(&b, "- `%s/%s`: %s\n", c.Group, c.Name, strings.ReplaceAll(c.Skip, "\n", "; "))
		}
	}
	if !hasSkip {
		b.WriteString("None.\n")
	}
	return b.String()
}

func sampleValues(samples []Sample, value func(Sample) float64) []float64 {
	values := make([]float64, len(samples))
	for i, sample := range samples {
		values[i] = value(sample)
	}
	return values
}
