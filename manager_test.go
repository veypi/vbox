package vbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestCommandNormalCompletion(t *testing.T) {
	m := NewManager()
	m.SetNoSandbox(true)
	var out bytes.Buffer
	cmd := m.Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=basic"}
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "a\nb\nc\n" {
		t.Errorf("output = %q", out.String())
	}
}

func TestCommandNonzeroExitError(t *testing.T) {
	cmd := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=exit7"}
	cmd.NoSandbox = true
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("error = %T %v", err, err)
	}
	if exitErr.ExitCode() != 7 || cmd.ProcessState.ExitCode() != 7 {
		t.Fatalf("exit codes = %d, %d", exitErr.ExitCode(), cmd.ProcessState.ExitCode())
	}
}

func TestCommandCancel(t *testing.T) {
	m := NewManager()
	m.SetNoSandbox(true)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	cmd := m.CommandContext(ctx, os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=sleep"}
	cmd.Stdout = &out
	cmd.Stderr = &out
	start := time.Now()
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("cancel error = %T %v, want ExitError", err, err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("native command cancellation was rewritten to context.Canceled: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("cancellation did not terminate the process")
	}
	if !strings.Contains(out.String(), "partial") {
		t.Errorf("partial output = %q", out.String())
	}
}

func TestCommandUnknownProgram(t *testing.T) {
	cmd := Command("definitely-not-a-program-xyz")
	if cmd.Err == nil {
		t.Fatal("Command did not retain LookPath error")
	}
	err := cmd.Run()
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("error = %T %v", err, err)
	}
}

func TestManagerCloseKillsRunning(t *testing.T) {
	m := NewManager()
	m.SetNoSandbox(true)
	cmd := m.Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=sleep"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Run()
	}()
	// Give the child time to start before Close snapshots the running set.
	time.Sleep(300 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.Close(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("Command did not return after Close")
	}
	closed := m.Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	closed.Env = []string{"VBOX_RAW_TEST_CHILD=basic"}
	if err := closed.Run(); !errors.Is(err, errClosed) {
		t.Fatalf("Command accepted after Close: %v", err)
	}
}

func TestCommandEnvironmentNilAndEmpty(t *testing.T) {
	t.Setenv("VBOX_TEST_PLAIN", "inherited")
	t.Setenv("VBOX_TEST_TOKEN", "secret")
	m := NewManager()
	cmd := m.Command(os.Args[0])
	cmd.Env = nil
	env := cmd.Environ()
	if !envContains(env, "VBOX_TEST_PLAIN=inherited") {
		t.Fatal("confined command did not retain ordinary inherited variables")
	}
	// The manager is confined here: the token must be scrubbed while the plain
	// inherited variable remains.
	if envContains(env, "VBOX_TEST_TOKEN=secret") {
		t.Fatal("sensitive inherited variable was not scrubbed")
	}
	cmd.Env = []string{}
	env = cmd.Environ()
	if envContains(env, "VBOX_TEST_PLAIN=inherited") || envContains(env, "VBOX_TEST_TOKEN=secret") {
		t.Fatal("non-nil empty Env inherited host variables")
	}
	m.SetNoSandbox(true)
	cmd.Env = nil
	env = cmd.Environ()
	if !envContains(env, "VBOX_TEST_PLAIN=inherited") || !envContains(env, "VBOX_TEST_TOKEN=secret") {
		t.Fatal("NoSandbox command did not retain native inherited environment")
	}
}

func envContains(env []string, want string) bool {
	for _, item := range env {
		if item == want {
			return true
		}
	}
	return false
}

func TestCommandExplicitEnvironmentIsAuthoritative(t *testing.T) {
	t.Setenv("VBOX_TEST_PLAIN", "inherited")
	t.Setenv("VBOX_TEST_TOKEN", "secret")
	cmd := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=env", "VBOX_TEST_EXPLICIT=explicit"}
	cmd.NoSandbox = true
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(output); got != "plain= secret= explicit=explicit\n" {
		t.Fatalf("environment = %q", got)
	}
}

func TestConfinedCommandScrubsInheritedEnvironment(t *testing.T) {
	t.Setenv("VBOX_RAW_TEST_CHILD", "env")
	t.Setenv("VBOX_TEST_PLAIN", "inherited")
	t.Setenv("VBOX_TEST_TOKEN", "secret")
	m := NewManager()
	m.SetStateDir(t.TempDir())
	defer m.Close(context.Background())
	cmd := m.Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = nil
	cmd.Policy = Policy{
		FS:  NewFSRuleSet([]Rule{{Pattern: t.TempDir(), Effect: EffRW}}, EffDeny),
		Net: NetRuleSet{Default: true},
	}
	output, err := cmd.Output()
	if err != nil && strings.Contains(err.Error(), "no sandbox backend") {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := string(output); got != "plain=inherited secret= explicit=\n" {
		t.Fatalf("environment = %q", got)
	}
}

func TestCommandPipes(t *testing.T) {
	cmd := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=1"}
	cmd.NoSandbox = true
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 3)
	if _, err := io.ReadFull(stdout, first); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, []byte{0, 0xff, 0x81}) {
		t.Fatalf("first bytes = %x", first)
	}
	if _, err := stdin.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	_ = stdin.Close()
	second := make([]byte, 3)
	if _, err := io.ReadFull(stdout, second); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second, []byte{'\n', 0, 0xfe}) {
		t.Fatalf("second bytes = %x", second)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestCommandWaitBeforeStart(t *testing.T) {
	cmd := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=basic"}
	cmd.NoSandbox = true
	if err := cmd.Wait(); err == nil {
		t.Fatal("Wait before Start returned no error")
	}
	if err := cmd.Run(); err != nil {
		t.Fatalf("Run after premature Wait: %v", err)
	}
}

func TestCommandOutputAndCombinedOutput(t *testing.T) {
	cmd := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=stderr"}
	cmd.NoSandbox = true
	output, err := cmd.Output()
	if err != nil || string(output) != "out\n" {
		t.Fatalf("Output = %q, %v", output, err)
	}
	combined := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	combined.Env = []string{"VBOX_RAW_TEST_CHILD=stderr"}
	combined.NoSandbox = true
	output, err = combined.CombinedOutput()
	if err != nil || string(output) != "out\nerr\n" {
		t.Fatalf("CombinedOutput = %q, %v", output, err)
	}
	failed := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	failed.Env = []string{"VBOX_RAW_TEST_CHILD=exit7"}
	failed.NoSandbox = true
	output, err = failed.Output()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
		t.Fatalf("Output error = %T %v", err, err)
	}
	if string(output) != "out" || string(exitErr.Stderr) != "err" {
		t.Fatalf("Output stdout=%q stderr=%q", output, exitErr.Stderr)
	}
}
