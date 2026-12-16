package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	bench "github.com/veypi/vbox/bench"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "vbox-bench:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "compare" {
		return runCompare(args[1:])
	}
	flags := flag.NewFlagSet("vbox-bench", flag.ContinueOnError)
	benchPattern := flags.String("bench", ".", "regular expression selecting Group/Name")
	benchTime := flags.String("benchtime", "", "override each selected case's duration or Nx iteration count")
	count := flags.Int("count", 5, "native Go benchmark samples per case")
	outDir := flags.String("out", "reports", "output directory")
	profile := flags.String("profile", "local", "logical reference-machine profile")
	testBinary := flags.String("testbin", "", "run a precompiled bench test binary instead of go test")
	revision := flags.String("revision", "", "override the VCS revision for source archives without .git")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *count < 1 {
		return errors.New("count must be positive")
	}
	selector, err := regexp.Compile(*benchPattern)
	if err != nil {
		return fmt.Errorf("invalid bench expression: %w", err)
	}
	root := ""
	if *testBinary != "" {
		root, err = os.Getwd()
		if err == nil {
			*testBinary, err = filepath.Abs(*testBinary)
		}
	} else {
		root, err = findModuleRoot()
	}
	if err != nil {
		return err
	}
	environment := collectEnvironment(root, *profile)
	if *revision != "" {
		environment.VboxRevision = *revision
	}
	report := bench.Report{
		Schema:      bench.SchemaVersion,
		CreatedAt:   time.Now().UTC(),
		Environment: environment,
	}
	var raw strings.Builder
	selected := 0
	for _, c := range bench.Suite() {
		if !selector.MatchString(c.FullName()) {
			continue
		}
		selected++
		caseBenchTime := c.BenchTime
		if *benchTime != "" {
			caseBenchTime = *benchTime
		}
		if caseBenchTime == "" {
			caseBenchTime = "100ms"
		}
		runs := 1
		samplesPerRun := *count
		if c.ColdProcess {
			runs = *count
			samplesPerRun = 1
			caseBenchTime = "1x"
		}
		var caseSamples []bench.Sample
		caseSkip := ""
		for run := 0; run < runs; run++ {
			benchFilter := "^BenchmarkVbox$/^" + regexp.QuoteMeta(c.Group) + "$/^" + regexp.QuoteMeta(c.Name) + "$"
			commandName := "go"
			args := []string{
				"test",
				"-v",
				"-run=^$",
				"-bench=" + benchFilter,
				"-benchmem",
				"-benchtime=" + caseBenchTime,
				"-count=" + strconv.Itoa(samplesPerRun),
				"-mod=readonly",
				".",
			}
			if *testBinary != "" {
				commandName = *testBinary
				args = []string{
					"-test.v=true",
					"-test.run=^$",
					"-test.bench=" + benchFilter,
					"-test.benchmem=true",
					"-test.benchtime=" + caseBenchTime,
					"-test.count=" + strconv.Itoa(samplesPerRun),
				}
			}
			cmd := exec.Command(commandName, args...)
			cmd.Dir = root
			cmd.Env = setEnv(os.Environ(), "GOWORK", "off")
			fmt.Fprintf(&raw, "$ %s %s\n", commandName, strings.Join(args, " "))
			output, commandErr := cmd.CombinedOutput()
			raw.Write(output)
			if len(output) > 0 && output[len(output)-1] != '\n' {
				raw.WriteByte('\n')
			}
			cpu, samples, skip, parseErr := bench.ParseBenchmarkOutput(string(output))
			if parseErr != nil {
				return fmt.Errorf("%s: %w", c.FullName(), parseErr)
			}
			if cpu != "" {
				report.Environment.CPU = cpu
			}
			if commandErr != nil {
				writeFailureRaw(*outDir, raw.String())
				return fmt.Errorf("%s: %w\n%s", c.FullName(), commandErr, output)
			}
			if len(samples) == 0 && skip == "" {
				writeFailureRaw(*outDir, raw.String())
				return fmt.Errorf("%s produced no samples\n%s", c.FullName(), output)
			}
			caseSamples = append(caseSamples, samples...)
			if skip != "" {
				caseSkip = skip
				break
			}
		}
		updateBackend(&report.Environment, c, len(caseSamples) > 0, caseSkip != "")
		report.Cases = append(report.Cases, bench.CaseResult{
			Group: c.Group, Name: c.Name, Noise: c.Noise, Samples: caseSamples, Skip: caseSkip,
		})
		fmt.Printf("%s: %d samples\n", c.FullName(), len(caseSamples))
	}
	if selected == 0 {
		return errors.New("no benchmark cases selected")
	}
	base, err := bench.WriteReports(report, raw.String(), *outDir)
	if err != nil {
		return err
	}
	fmt.Printf("wrote %s.{txt,json,md} and latest.*\n", base)
	return nil
}

func runCompare(args []string) error {
	flags := flag.NewFlagSet("vbox-bench compare", flag.ContinueOnError)
	threshold := flags.Float64("threshold", 20, "absolute median delta percentage required for a stable hint")
	maxMAD := flags.Float64("max-mad", 10, "maximum MAD/median percentage for a stable hint")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *threshold < 0 || *maxMAD < 0 {
		return errors.New("threshold and max-mad must be non-negative")
	}
	if flags.NArg() != 2 {
		return errors.New("usage: vbox-bench compare [flags] baseline.json current.json")
	}
	baseline, err := readReport(flags.Arg(0))
	if err != nil {
		return err
	}
	current, err := readReport(flags.Arg(1))
	if err != nil {
		return err
	}
	if baseline.Schema != bench.SchemaVersion || current.Schema != bench.SchemaVersion {
		return fmt.Errorf("schema mismatch: baseline=%q current=%q want=%q", baseline.Schema, current.Schema, bench.SchemaVersion)
	}
	differences := bench.FingerprintDiff(baseline.Environment, current.Environment)
	compatible := len(differences) == 0
	fmt.Printf("baseline %s (%s)\ncurrent  %s (%s)\n", flags.Arg(0), baseline.CreatedAt.Format(time.RFC3339), flags.Arg(1), current.CreatedAt.Format(time.RFC3339))
	if baseline.Environment.VboxDirty || current.Environment.VboxDirty {
		fmt.Println("WARNING: at least one report was produced from a dirty tree")
	}
	for _, difference := range differences {
		fmt.Println("WARNING fingerprint:", difference)
	}
	if !compatible {
		fmt.Println("WARNING: fingerprints differ; regression labels are disabled")
	}
	comparisons := bench.CompareReports(baseline, current, *threshold, *maxMAD, compatible)
	if len(comparisons) == 0 {
		return errors.New("reports contain no cases")
	}
	for _, c := range comparisons {
		status := c.Status
		if status == "" {
			status = "-"
		}
		fmt.Printf("%s noise=%s n=%d/%d baseline=%.3fns current=%.3fns delta=%.2f%% MAD=%.2f%%/%.2f%% status=%s\n",
			c.Name, c.Noise, c.BaselineSamples, c.CurrentSamples, c.BaselineMedian, c.CurrentMedian,
			c.DeltaPct, c.BaselineMADPct, c.CurrentMADPct, status)
	}
	return nil
}

func readReport(path string) (bench.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return bench.Report{}, err
	}
	var report bench.Report
	if err := json.Unmarshal(data, &report); err != nil {
		return bench.Report{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return report, nil
}

func updateBackend(environment *bench.Environment, c bench.Case, ran, skipped bool) {
	if c.Group == "egress" {
		if ran {
			environment.Backend = "seatbelt"
		} else if skipped && environment.Backend == "not-exercised" {
			environment.Backend = "unavailable"
		}
		return
	}
	confined := false
	baseline := ""
	switch c.Name {
	case "native", "pipeline_native", "cancel_native":
		baseline = "native-baseline"
	case "pipeline_nosandbox":
		baseline = "nosandbox-baseline"
	case "confined_warm_rows_10", "confined_warm_rows_500", "confined_warm_deny", "confined_cold_deny", "backend_cold", "pipeline_confined", "cancel_confined":
		confined = true
	default:
		return
	}
	if baseline != "" && environment.Backend == "not-exercised" {
		environment.Backend = baseline
	}
	if !confined {
		return
	}
	if ran {
		switch runtime.GOOS {
		case "darwin":
			environment.Backend = "seatbelt"
		case "linux":
			environment.Backend = "bwrap"
			environment.BackendVersion = commandOutput("", "bwrap", "--version")
		case "windows":
			environment.Backend = "windows-token"
		}
		return
	}
	if skipped && (environment.Backend == "not-exercised" || environment.Backend == "nosandbox-baseline" || environment.Backend == "native-baseline") {
		environment.Backend = "unavailable"
	}
}

func findModuleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		data, readErr := os.ReadFile(filepath.Join(dir, "go.mod"))
		if readErr == nil && strings.Contains(string(data), "module github.com/veypi/vbox/bench") {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("run from the vbox/bench module or one of its subdirectories")
		}
		dir = parent
	}
}

func collectEnvironment(root, profile string) bench.Environment {
	environment := bench.Environment{
		Profile:        profile,
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		CPU:            "unknown",
		OS:             osDescription(),
		GoVersion:      runtime.Version(),
		VboxVersion:    readTrimmed(filepath.Join(root, "..", "VERSION")),
		VboxRevision:   commandOutput(root, "git", "rev-parse", "HEAD"),
		Backend:        "not-exercised",
		FixtureVersion: bench.FixtureVersion,
	}
	environment.VboxDirty = commandOutput(root, "git", "status", "--porcelain") != ""
	return environment
}

func osDescription() string {
	if runtime.GOOS == "windows" {
		version := commandOutput("", "powershell", "-NoProfile", "-Command", "[Environment]::OSVersion.Version.ToString()")
		if version != "unknown" {
			return "Windows " + version
		}
		return commandOutput("", "cmd", "/c", "ver")
	}
	return commandOutput("", "uname", "-srm")
}

func commandOutput(dir, name string, args ...string) string {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	output, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	value := strings.TrimSpace(string(output))
	if value == "" {
		return "unknown"
	}
	return value
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func setEnv(environment []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(environment)+1)
	for _, item := range environment {
		if !strings.HasPrefix(item, prefix) {
			out = append(out, item)
		}
	}
	return append(out, prefix+value)
}

func writeFailureRaw(outDir, raw string) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return
	}
	name := "failed-" + time.Now().UTC().Format("20060102T150405.000000000Z") + ".txt"
	_ = os.WriteFile(filepath.Join(outDir, name), []byte(raw), 0o644)
}
