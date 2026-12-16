package bench

import (
	"testing"

	"github.com/veypi/vbox"
)

type launchConfig struct {
	rows        int
	deny        bool
	noSandbox   bool
	coldDeny    bool
	coldBackend bool
}

func launchCases() []Case {
	return []Case{
		{Group: "launch", Name: "nosandbox", Noise: Noisy, BenchTime: "20x", Fn: launchBenchmark(launchConfig{rows: 10, noSandbox: true})},
		{Group: "launch", Name: "confined_warm_rows_10", Noise: Noisy, BenchTime: "20x", Fn: launchBenchmark(launchConfig{rows: 10})},
		{Group: "launch", Name: "confined_warm_rows_500", Noise: Noisy, BenchTime: "20x", Fn: launchBenchmark(launchConfig{rows: 500})},
		{Group: "launch", Name: "confined_warm_deny", Noise: Noisy, BenchTime: "20x", Fn: launchBenchmark(launchConfig{rows: 10, deny: true})},
		{Group: "launch", Name: "confined_cold_deny", Noise: Noisy, BenchTime: "20x", Fn: launchBenchmark(launchConfig{rows: 10, deny: true, coldDeny: true})},
		{Group: "launch", Name: "backend_cold", Noise: Noisy, BenchTime: "1x", ColdProcess: true, Fn: launchBenchmark(launchConfig{rows: 10, coldBackend: true})},
	}
}

func launchBenchmark(config launchConfig) func(*testing.B) {
	return func(b *testing.B) {
		argv := trivialArgv(b)
		root := b.TempDir()
		policy := isolatedPolicy(b, root, config.rows, config.deny)
		run := func(manager *vbox.Manager) {
			code, err := runTrivial(manager, argv, root, policy, config.noSandbox)
			skipWithoutBackend(b, err)
			if err != nil {
				b.Fatalf("launch: %v", err)
			}
			if code != 0 {
				b.Fatalf("exit code=%d", code)
			}
		}
		if config.coldBackend {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				manager := newIsolatedManager(b, root)
				run(manager)
				closeManager(b, manager)
			}
			return
		}
		if config.coldDeny {
			// Warm the backend and persistent host ACL state without sharing the
			// per-iteration Manager deny cache.
			manager := newIsolatedManager(b, root)
			run(manager)
			closeManager(b, manager)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				manager = newIsolatedManager(b, root)
				b.StartTimer()
				run(manager)
				b.StopTimer()
				closeManager(b, manager)
			}
			return
		}
		manager := newIsolatedManager(b, root)
		defer closeManager(b, manager)
		// Correctness precheck and warm-up are excluded from the measured samples.
		run(manager)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			run(manager)
		}
	}
}
