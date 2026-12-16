package vbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"
)

func TestRawProcessChild(t *testing.T) {
	switch os.Getenv("VBOX_RAW_TEST_CHILD") {
	case "":
		return
	case "error":
		_, _ = os.Stdout.Write([]byte{0, 0xff, 0x81})
		var ack [1]byte
		_, _ = os.Stdin.Read(ack[:])
		_, _ = os.Stdout.Write([]byte{'\n', 0, 0xfe})
		os.Exit(0)
	case "stderr":
		_, _ = os.Stdout.WriteString("out\n")
		_, _ = os.Stderr.WriteString("err\n")
		os.Exit(0)
	case "basic":
		_, _ = os.Stdout.WriteString("a\nb\nc\n")
		os.Exit(0)
	case "exit7":
		_, _ = os.Stdout.WriteString("out")
		_, _ = os.Stderr.WriteString("err")
		os.Exit(7)
	case "sleep":
		_, _ = os.Stdout.WriteString("partial\n")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "env":
		_, _ = fmt.Fprintf(os.Stdout, "plain=%s secret=%s explicit=%s\n",
			os.Getenv("VBOX_TEST_PLAIN"), os.Getenv("VBOX_TEST_TOKEN"), os.Getenv("VBOX_TEST_EXPLICIT"))
		os.Exit(0)
	case "1":
		_, _ = os.Stdout.Write([]byte{0, 0xff, 0x81})
		var ack [1]byte
		_, _ = os.Stdin.Read(ack[:])
		_, _ = os.Stdout.Write([]byte{'\n', 0, 0xfe})
		os.Exit(0)
	}
}

type rawHandshakeWriter struct {
	buffer bytes.Buffer
	closed bool
}

func (w *rawHandshakeWriter) Write(p []byte) (int, error) { return w.buffer.Write(p) }
func (w *rawHandshakeWriter) Bytes() []byte               { return w.buffer.Bytes() }
func (w *rawHandshakeWriter) Close() error                { w.closed = true; return nil }

func TestCommandRawBinaryHandshakeAndOwnership(t *testing.T) {
	in, out := io.Pipe()
	defer in.Close()
	defer out.Close()
	w := &rawHandshakeWriter{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := CommandContext(ctx, os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=1"}
	cmd.NoSandbox = true
	cmd.Stdin = in
	cmd.Stdout = w
	cmd.Stderr = io.Discard
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	go func() {
		_, _ = out.Write([]byte{1})
		_ = out.Close()
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Bytes(), []byte{0, 0xff, 0x81, '\n', 0, 0xfe}) {
		t.Fatalf("bytes=%x", w.Bytes())
	}
	if w.closed {
		t.Fatal("command closed caller-owned writer")
	}
}

func TestCommandRawStderrDelivered(t *testing.T) {
	var outBuf, errBuf bytes.Buffer
	cmd := Command(os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=stderr"}
	cmd.NoSandbox = true
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if got := outBuf.String(); got != "out\n" {
		t.Fatalf("stdout=%q", got)
	}
	if got := errBuf.String(); got != "err\n" {
		t.Fatalf("stderr=%q", got)
	}
}

type failingRawWriter struct{ err error }

func (w failingRawWriter) Write([]byte) (int, error) { return 0, w.err }

func TestCommandRawWriteError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	want := errors.New("protocol consumer failed")
	cmd := CommandContext(ctx, os.Args[0], "-test.run=^TestRawProcessChild$")
	cmd.Env = []string{"VBOX_RAW_TEST_CHILD=error"}
	cmd.NoSandbox = true
	cmd.Stdout = failingRawWriter{want}
	cmd.Stderr = io.Discard
	if err := cmd.Run(); !errors.Is(err, want) {
		t.Fatalf("write error lost: %v", err)
	}
}
