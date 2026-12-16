package bench

import (
	"fmt"
	"io"
	"os"
	"testing"
)

func TestVboxBenchHelper(t *testing.T) {
	mode := os.Getenv(helperModeEnv)
	if mode == "" {
		return
	}
	switch mode {
	case "copy":
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "wait":
		fmt.Fprintln(os.Stdout, "ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	case "noop":
		os.Exit(0)
	case "http-connect", "http-absolute", "socks-connect":
		err := runEgressHelper(mode)
		if os.Getenv(egressExpectEnv) == "denied" {
			if err == nil {
				os.Exit(2)
			}
			os.Exit(0)
		}
		if err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	default:
		os.Exit(2)
	}
}
