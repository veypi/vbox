package bench

import (
	"math"
	"strings"
	"testing"
)

func TestParseBenchmarkOutput(t *testing.T) {
	output := `goos: darwin
goarch: arm64
cpu: Test CPU
BenchmarkVbox/match-net/resolve_last_rows_10-8    100    12.5 ns/op    64 B/op    2 allocs/op    1000 MB/s
BenchmarkVbox/match-net/resolve_last_rows_10-8    200    10.0 ns/op    32 B/op    1 allocs/op    2000 MB/s
PASS
`
	cpu, samples, skip, err := ParseBenchmarkOutput(output)
	if err != nil {
		t.Fatal(err)
	}
	if cpu != "Test CPU" || skip != "" || len(samples) != 2 {
		t.Fatalf("unexpected parse result: cpu=%q skip=%q samples=%d", cpu, skip, len(samples))
	}
	first := samples[0]
	if first.Name != "BenchmarkVbox/match-net/resolve_last_rows_10" || first.N != 100 ||
		first.DurationNS != 1250 || first.NsPerOp != 12.5 || first.BytesPerOp != 64 ||
		first.AllocsPerOp != 2 || first.BPerSec != 1e9 {
		t.Fatalf("unexpected first sample: %+v", first)
	}
}

func TestParseBenchmarkSkip(t *testing.T) {
	output := "BenchmarkVbox/launch/cold\n    launch.go:40: host has no backend\n--- SKIP: BenchmarkVbox/launch/cold\nPASS\n"
	_, samples, skip, err := ParseBenchmarkOutput(output)
	if err != nil || len(samples) != 0 || !strings.Contains(skip, "host has no backend") || strings.Contains(skip, "PASS") {
		t.Fatalf("samples=%v skip=%q err=%v", samples, skip, err)
	}
}

func TestMedianAndMAD(t *testing.T) {
	values := []float64{9, 1, 5, 3, 7}
	if got := Median(values); got != 5 {
		t.Fatalf("median=%v", got)
	}
	if got := MAD(values); math.Abs(got-2) > 1e-9 {
		t.Fatalf("MAD=%v", got)
	}
	if values[0] != 9 {
		t.Fatal("Median mutated its input")
	}
}
