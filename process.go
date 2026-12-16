package vbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// Cmd represents an external command prepared to run under a Policy. Its
// process fields and execution methods follow os/exec.Cmd. Policy and NoSandbox
// are read when Start is called. Dir grants no filesystem access by itself.
//
// On Unix, confined launchers currently reject a changed Args[0]. Windows
// supports it through the native CreateProcess command line.
type Cmd struct {
	Path         string
	Args         []string
	Env          []string
	Dir          string
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
	ExtraFiles   []*os.File
	SysProcAttr  *syscall.SysProcAttr
	Process      *os.Process
	ProcessState *os.ProcessState
	Err          error
	Cancel       func() error
	WaitDelay    time.Duration
	Policy       Policy
	NoSandbox    bool

	ctx          context.Context
	manager      *Manager
	native       *exec.Cmd
	initialArgv0 string
	started      bool
	stdinPipe    bool
	stdoutPipe   bool
	stderrPipe   bool
	handle       *procHandle
	plan         launchPlan
	ownedCache   *resourceCache
	finishOnce   sync.Once
}

// Command returns a Cmd with the same path lookup and argument semantics as
// exec.Command. Without a Manager, per-command resources are released by Wait.
func Command(name string, arg ...string) *Cmd {
	return newCommand(nil, nil, name, arg...)
}

// CommandContext is Command with context cancellation. The default Cancel
// kills the process tree; callers may replace Cancel and WaitDelay before Start.
func CommandContext(ctx context.Context, name string, arg ...string) *Cmd {
	if ctx == nil {
		panic("nil Context")
	}
	return newCommand(nil, ctx, name, arg...)
}

// Command returns a command supervised by m, sharing its sandbox cache and log.
func (m *Manager) Command(name string, arg ...string) *Cmd {
	return newCommand(m, nil, name, arg...)
}

// CommandContext is Command with context cancellation and Manager supervision.
func (m *Manager) CommandContext(ctx context.Context, name string, arg ...string) *Cmd {
	if ctx == nil {
		panic("nil Context")
	}
	return newCommand(m, ctx, name, arg...)
}

func newCommand(m *Manager, ctx context.Context, name string, arg ...string) *Cmd {
	var native *exec.Cmd
	if ctx == nil {
		native = exec.Command(name, arg...)
	} else {
		native = exec.CommandContext(ctx, name, arg...)
	}
	c := &Cmd{
		Path:         native.Path,
		Args:         native.Args,
		Env:          native.Env,
		Dir:          native.Dir,
		Err:          native.Err,
		WaitDelay:    native.WaitDelay,
		ctx:          ctx,
		manager:      m,
		native:       native,
		initialArgv0: native.Args[0],
	}
	if ctx != nil {
		c.Cancel = func() error {
			if c.native == nil || c.native.Process == nil {
				return os.ErrProcessDone
			}
			killProcessTree(c.native.Process.Pid)
			return nil
		}
	}
	return c
}

func (c *Cmd) confined() bool {
	return !c.NoSandbox && (c.manager == nil || !c.manager.noSandbox.Load())
}

func (c *Cmd) logFunc() func(string, ...any) {
	if c.manager == nil {
		return nil
	}
	return c.manager.logFunc()
}

// Environ returns the base environment as os/exec.Cmd.Environ does. In confined
// mode a nil Env is scrubbed. Launch-specific variables, such as a darwin egress
// proxy, are added later by Start and therefore cannot appear here.
func (c *Cmd) Environ() []string {
	native := &exec.Cmd{Path: c.Path, Args: c.Args, Env: c.Env, Dir: c.Dir}
	if c.confined() && c.Env == nil {
		native.Env = ScrubEnv(os.Environ())
	}
	return native.Environ()
}

// String returns a human-readable representation of the target command.
func (c *Cmd) String() string {
	return (&exec.Cmd{Path: c.Path, Args: c.Args}).String()
}

func (c *Cmd) syncNative() {
	c.native.Path = c.Path
	c.native.Args = c.Args
	c.native.Env = c.Env
	c.native.Dir = c.Dir
	c.native.ExtraFiles = c.ExtraFiles
	c.native.SysProcAttr = c.SysProcAttr
	c.native.Err = c.Err
	c.native.Cancel = c.Cancel
	c.native.WaitDelay = c.WaitDelay
	if !c.stdinPipe {
		c.native.Stdin = c.Stdin
	}
	if !c.stdoutPipe {
		c.native.Stdout = c.Stdout
	}
	if !c.stderrPipe {
		c.native.Stderr = c.Stderr
	}
}

// Start prepares the sandbox plan and starts the process. All public process
// fields are snapshotted here; subsequent changes do not affect this run.
func (c *Cmd) Start() error {
	if c.started {
		return errors.New("exec: already started")
	}
	c.started = true
	c.syncNative()
	if c.Err != nil {
		return c.Err
	}
	if c.Path == "" {
		return errors.New("exec: no command")
	}

	h := &procHandle{done: make(chan struct{})}
	c.handle = h
	if c.manager != nil {
		if err := c.manager.track(h); err != nil {
			return err
		}
	} else {
		c.ownedCache = newResourceCache()
	}
	succeeded := false
	defer func() {
		if !succeeded {
			c.finish()
		}
	}()

	confined := c.confined()
	argv := c.Args
	if len(argv) == 0 {
		argv = []string{c.Path}
	}
	if confined {
		customArgv0 := len(c.Args) > 0 && c.Args[0] != c.initialArgv0
		if customArgv0 && runtime.GOOS != "windows" {
			return errors.New("exec: custom argv0 is not supported by this sandbox launcher")
		}
		// Unix wrappers need the resolved executable path. Windows retains the
		// caller's Args[0], which is where its native argv0 override lives.
		if runtime.GOOS != "windows" {
			argv = append([]string(nil), argv...)
			argv[0] = c.Path
		}
		cache := c.ownedCache
		if c.manager != nil {
			cache = c.manager.cache
		}
		spec := confineSpec{
			ctx:       c.ctx,
			workdir:   c.Dir,
			argv:      argv,
			fsRules:   c.Policy.FS,
			netRules:  c.Policy.Net,
			logf:      c.logFunc(),
			resources: cache,
		}
		plan, err := planConfined(spec)
		if err != nil {
			return err
		}
		c.plan = plan
		c.native.Path = plan.argv[0]
		if runtime.GOOS == "windows" {
			c.native.Path = c.Path
		}
		c.native.Args = plan.argv
	}

	baseEnv := c.native.Environ()
	var env []string
	if c.Env == nil {
		if confined {
			baseEnv = ScrubEnv(baseEnv)
		}
		// Platform variables override inherited host values.
		env = append(baseEnv, c.plan.env...)
	} else {
		// Explicit values override non-forced platform variables.
		env = append(append([]string{}, c.plan.env...), baseEnv...)
	}
	c.native.Env = processEnv(env, c.plan.forcedEnv)
	SetSysProcAttr(c.native)
	if c.plan.token != 0 {
		if err := applyToken(c.native, c.plan.token); err != nil {
			closeToken(c.plan.token)
			return err
		}
	}
	if err := c.native.Start(); err != nil {
		closeToken(c.plan.token)
		return err
	}
	closeToken(c.plan.token)
	c.Process = c.native.Process
	h.pid.Store(int64(c.Process.Pid))
	if h.stopRequested() {
		killProc(h)
	}

	if c.plan.job != 0 {
		if err := assignJob(c.Process.Pid, c.plan.job); err != nil {
			_ = c.Process.Kill()
			_ = c.native.Wait()
			c.ProcessState = c.native.ProcessState
			return err
		}
	}
	if limit := rssLimitBytes(); limit > 0 {
		go monitorGroupRSS(h, limit)
	}
	succeeded = true
	return nil
}

// Wait waits for the process to exit and releases all per-command resources.
func (c *Cmd) Wait() error {
	err := c.native.Wait()
	c.ProcessState = c.native.ProcessState
	if c.handle != nil {
		c.finish()
	}
	return err
}

func (c *Cmd) finish() {
	c.finishOnce.Do(func() {
		if c.plan.cleanup != nil {
			c.plan.cleanup()
		}
		if c.ownedCache != nil {
			_ = c.ownedCache.Close()
		}
		if c.manager != nil && c.handle != nil {
			c.manager.untrack(c.handle)
		}
		if c.handle != nil {
			close(c.handle.done)
		}
	})
}

// Run starts the command and waits for it to complete.
func (c *Cmd) Run() error {
	if err := c.Start(); err != nil {
		return err
	}
	return c.Wait()
}

// Output runs the command and returns its standard output. If Stderr is nil and
// the command returns an ExitError, ExitError.Stderr contains a subset of stderr.
func (c *Cmd) Output() ([]byte, error) {
	if c.Stdout != nil || c.stdoutPipe {
		return nil, errors.New("exec: Stdout already set")
	}
	var stdout bytes.Buffer
	c.Stdout = &stdout
	var stderr bytes.Buffer
	if c.Stderr == nil && !c.stderrPipe {
		c.Stderr = &stderr
	}
	err := c.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && c.Stderr == &stderr {
		exitErr.Stderr = stderr.Bytes()
	}
	return stdout.Bytes(), err
}

// CombinedOutput runs the command and returns stdout and stderr interleaved in
// the same order as os/exec.Cmd.CombinedOutput.
func (c *Cmd) CombinedOutput() ([]byte, error) {
	if c.Stdout != nil || c.stdoutPipe {
		return nil, errors.New("exec: Stdout already set")
	}
	if c.Stderr != nil || c.stderrPipe {
		return nil, errors.New("exec: Stderr already set")
	}
	var output bytes.Buffer
	c.Stdout = &output
	c.Stderr = &output
	err := c.Run()
	return output.Bytes(), err
}

// StdinPipe returns a pipe connected to the command's standard input.
func (c *Cmd) StdinPipe() (io.WriteCloser, error) {
	if c.started {
		return nil, errors.New("exec: already started")
	}
	c.syncNative()
	pipe, err := c.native.StdinPipe()
	if err == nil {
		c.stdinPipe = true
	}
	return pipe, err
}

// StdoutPipe returns a pipe connected to the command's standard output.
func (c *Cmd) StdoutPipe() (io.ReadCloser, error) {
	if c.started {
		return nil, errors.New("exec: already started")
	}
	c.syncNative()
	pipe, err := c.native.StdoutPipe()
	if err == nil {
		c.stdoutPipe = true
	}
	return pipe, err
}

// StderrPipe returns a pipe connected to the command's standard error.
func (c *Cmd) StderrPipe() (io.ReadCloser, error) {
	if c.started {
		return nil, errors.New("exec: already started")
	}
	c.syncNative()
	pipe, err := c.native.StderrPipe()
	if err == nil {
		c.stderrPipe = true
	}
	return pipe, err
}
