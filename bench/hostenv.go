package bench

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/veypi/vbox"
)

const helperModeEnv = "VBOX_BENCH_HELPER"

func trivialArgv(b *testing.B) []string {
	b.Helper()
	if runtime.GOOS == "windows" {
		path, err := exec.LookPath("cmd")
		if err != nil {
			b.Skip("no cmd.exe on this host")
		}
		return []string{path, "/c", "exit 0"}
	}
	for _, name := range []string{"sh", "bash"} {
		if path, err := exec.LookPath(name); err == nil {
			return []string{path, "-c", "true"}
		}
	}
	b.Skip("no POSIX shell on this host")
	return nil
}

func helperArgv() []string {
	return []string{os.Args[0], "-test.run=^TestVboxBenchHelper$"}
}

func helperEnv(mode string) []string {
	return []string{helperModeEnv + "=" + mode}
}

func isolatedPolicy(b *testing.B, root string, rows int, deny bool) vbox.Policy {
	b.Helper()
	if rows < 1 {
		rows = 1
	}
	rules := make([]vbox.Rule, 0, rows)
	if deny {
		denied := filepath.Join(root, "denied")
		if err := os.MkdirAll(denied, 0o755); err != nil {
			b.Fatal(err)
		}
		rules = append(rules, vbox.Rule{Pattern: denied, Effect: vbox.EffDeny, Level: 1})
	}
	for len(rules) < rows {
		rules = append(rules, vbox.Rule{Pattern: root, Effect: vbox.EffRW})
	}
	return vbox.Policy{
		FS:  vbox.NewFSRuleSet(rules, vbox.EffDeny),
		Net: vbox.NetRuleSet{Default: true},
	}
}

func newIsolatedManager(b *testing.B, root string) *vbox.Manager {
	b.Helper()
	state := filepath.Join(root, "state")
	if err := os.MkdirAll(state, 0o755); err != nil {
		b.Fatal(err)
	}
	manager := vbox.NewManager()
	manager.SetStateDir(state)
	return manager
}

func closeManager(b *testing.B, manager *vbox.Manager) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := manager.Close(ctx); err != nil {
		b.Fatalf("close manager: %v", err)
	}
}

func runTrivial(manager *vbox.Manager, argv []string, root string, policy vbox.Policy, noSandbox bool) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	options := vbox.StartOptions{
		Workdir:   root,
		Exec:      argv,
		Policy:    policy,
		NoSandbox: noSandbox,
		RawOutput: true,
	}
	var stderr strings.Builder
	code, err := manager.RunProcess(ctx, options, nil, nil, &stderr)
	if err != nil {
		return code, fmt.Errorf("%w (stderr=%s)", err, strings.TrimSpace(stderr.String()))
	}
	return code, nil
}

func skipWithoutBackend(b *testing.B, err error) {
	b.Helper()
	if err != nil && strings.Contains(err.Error(), "no sandbox backend") {
		b.Skipf("real sandbox backend unavailable: %v", err)
	}
}
