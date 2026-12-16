package bench

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/veypi/vbox"
)

type processResult struct {
	code int
	err  error
}

func processCases() []Case {
	return []Case{
		{Group: "process", Name: "pipeline_nosandbox", Noise: Noisy, BenchTime: "5x", Fn: pipelineBenchmark(false, true, false)},
		{Group: "process", Name: "pipeline_confined", Noise: Noisy, BenchTime: "5x", Fn: pipelineBenchmark(true, true, false)},
		{Group: "process", Name: "output_raw_windows", Noise: Noisy, BenchTime: "5x", Requires: []string{"windows-output"}, Fn: pipelineBenchmark(false, true, true)},
		{Group: "process", Name: "output_text_windows", Noise: Noisy, BenchTime: "5x", Requires: []string{"windows-output"}, Fn: pipelineBenchmark(false, false, true)},
		{Group: "process", Name: "cancel_nosandbox", Noise: Noisy, BenchTime: "20x", Fn: cancelBenchmark(false)},
		{Group: "process", Name: "cancel_confined", Noise: Noisy, BenchTime: "20x", Fn: cancelBenchmark(true)},
		{Group: "process", Name: "scrub_env_1000", Noise: Stable, Fn: scrubEnvBenchmark(1000)},
	}
}

func processOptions(root string, policy vbox.Policy, confined bool, mode string, raw bool) vbox.StartOptions {
	return vbox.StartOptions{
		Workdir:   root,
		Exec:      helperArgv(),
		Env:       helperEnv(mode),
		Policy:    policy,
		NoSandbox: !confined,
		RawOutput: raw,
	}
}

func pipelineBenchmark(confined, raw, windowsOnly bool) func(*testing.B) {
	return func(b *testing.B) {
		if windowsOnly && !isWindows() {
			b.Skip("RawOutput text transcoding differs only on Windows")
		}
		line := []byte("vbox benchmark payload: 0123456789abcdef\n")
		payload := bytes.Repeat(line, (4<<20)/len(line))
		root := b.TempDir()
		policy := isolatedPolicy(b, root, 10, false)
		manager := newIsolatedManager(b, root)
		defer closeManager(b, manager)
		options := processOptions(root, policy, confined, "copy", raw)
		run := func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			code, err := manager.RunProcess(ctx, options, bytes.NewReader(payload), io.Discard, io.Discard)
			skipWithoutBackend(b, err)
			if err != nil {
				b.Fatalf("pipeline: %v", err)
			}
			if code != 0 {
				b.Fatalf("pipeline exit=%d", code)
			}
		}
		run()
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			run()
		}
	}
}

func cancelBenchmark(confined bool) func(*testing.B) {
	return func(b *testing.B) {
		root := b.TempDir()
		policy := isolatedPolicy(b, root, 10, false)
		manager := newIsolatedManager(b, root)
		defer closeManager(b, manager)
		options := processOptions(root, policy, confined, "wait", true)
		run := func() {
			cancel, done, cleanup, err := startCancellable(manager, options)
			if err != nil {
				skipWithoutBackend(b, err)
				b.Fatalf("start cancellation helper: %v", err)
			}
			cancel()
			result := <-done
			cleanup()
			if !errors.Is(result.err, context.Canceled) {
				b.Fatalf("cancel error=%v code=%d", result.err, result.code)
			}
		}
		run()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			cancel, done, cleanup, err := startCancellable(manager, options)
			if err != nil {
				b.Fatalf("start cancellation helper: %v", err)
			}
			b.StartTimer()
			cancel()
			result := <-done
			b.StopTimer()
			cleanup()
			if !errors.Is(result.err, context.Canceled) {
				b.Fatalf("cancel error=%v code=%d", result.err, result.code)
			}
		}
	}
}

func startCancellable(manager *vbox.Manager, options vbox.StartOptions) (context.CancelFunc, <-chan processResult, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	stdinReader, stdinWriter := io.Pipe()
	stdoutReader, stdoutWriter := io.Pipe()
	done := make(chan processResult, 1)
	go func() {
		code, err := manager.RunProcess(ctx, options, stdinReader, stdoutWriter, io.Discard)
		_ = stdoutWriter.Close()
		done <- processResult{code: code, err: err}
	}()
	stop := func() {
		cancel()
		_ = stdinWriter.Close()
	}
	cleanup := func() {
		stop()
		_ = stdoutReader.Close()
	}
	line, err := bufio.NewReader(stdoutReader).ReadString('\n')
	if err != nil {
		stop()
		result := <-done
		cleanup()
		if result.err != nil {
			return nil, nil, nil, result.err
		}
		return nil, nil, nil, err
	}
	if strings.TrimSpace(line) != "ready" {
		result := processResult{err: fmt.Errorf("helper readiness=%q", line)}
		stop()
		<-done
		cleanup()
		return nil, nil, nil, result.err
	}
	return stop, done, cleanup, nil
}

func scrubEnvBenchmark(size int) func(*testing.B) {
	return func(b *testing.B) {
		input := make([]string, size)
		want := 0
		for i := range input {
			name := fmt.Sprintf("BENCH_VALUE_%d", i)
			if i%5 == 0 {
				name = fmt.Sprintf("BENCH_TOKEN_%d", i)
			} else {
				want++
			}
			input[i] = name + "=value"
		}
		if got := len(vbox.ScrubEnv(input)); got != want {
			b.Fatalf("scrub len=%d want=%d", got, want)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			stringsSink = vbox.ScrubEnv(input)
			if len(stringsSink) != want {
				b.Fatal("scrub result changed")
			}
		}
	}
}

func isWindows() bool {
	return runtime.GOOS == "windows"
}
