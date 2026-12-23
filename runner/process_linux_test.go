// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package runner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRunnerEnv makes the test binary act as a long-lived runner process so
// SpawnProcess can exec a real binary through a symlinked path.
const fakeRunnerEnv = "GO_MICROVM_TEST_FAKE_RUNNER"

func TestMain(m *testing.M) {
	if os.Getenv(fakeRunnerEnv) != "" {
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestIsExpectedProcess_Self(t *testing.T) {
	// Our own process should match our own executable.
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to get self executable: %v", err)
	}

	pid := os.Getpid()
	if !isExpectedProcess(pid, selfExe) {
		t.Errorf("isExpectedProcess(%d, %q) = false, want true", pid, selfExe)
	}
}

func TestIsExpectedProcess_BaseNameFallbackForRelative(t *testing.T) {
	// A relative/bare binary name still matches by base name — that is the
	// documented fallback. Absolute mismatches must no longer pass.
	pid := os.Getpid()

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to get self executable: %v", err)
	}
	baseName := selfExe[len(selfExe)-len("runner.test"):] // last component
	if !isExpectedProcess(pid, baseName) {
		t.Errorf("isExpectedProcess with bare base name should match self")
	}
}

func TestIsExpectedProcess_AbsolutePathMismatchFails(t *testing.T) {
	pid := os.Getpid()

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to get self executable: %v", err)
	}
	baseName := selfExe[len(selfExe)-len("runner.test"):]
	if isExpectedProcess(pid, "/some/other/path/"+baseName) {
		t.Errorf("absolute path with different dir must not match even when base name matches")
	}
}

func TestIsExpectedProcess_WrongBinary(t *testing.T) {
	// Our process should NOT match a different binary name.
	pid := os.Getpid()
	if isExpectedProcess(pid, "/usr/bin/definitely-not-this-binary") {
		t.Error("isExpectedProcess should return false for wrong binary name")
	}
}

func TestIsExpectedProcess_NonExistentPID(t *testing.T) {
	// A PID that doesn't exist should return false.
	if isExpectedProcess(99999999, "/usr/bin/anything") {
		t.Error("isExpectedProcess should return false for non-existent PID")
	}
}

func TestIsExpectedProcess_ZeroPID(t *testing.T) {
	if isExpectedProcess(0, "/usr/bin/anything") {
		t.Error("isExpectedProcess should return false for PID 0")
	}
}

func TestProcess_Stop_SkipsSignalOnPIDRecycle(t *testing.T) {
	t.Parallel()

	// Simulate PID recycling: the process at our PID is alive, but the binary
	// path doesn't match runnerPath. Stop should detect the mismatch via
	// isExpectedProcess (reads /proc/PID/exe) and skip sending any signal.
	var signalSent bool
	p := &Process{
		pid:        os.Getpid(),
		runnerPath: "/usr/bin/definitely-not-this-binary",
		deps: processDeps{
			findProcess: func(_ int) (*os.Process, error) {
				return os.FindProcess(os.Getpid())
			},
			kill: func(_ int, _ syscall.Signal) error {
				signalSent = true
				return nil
			},
		},
	}

	err := p.Stop(context.Background())
	require.NoError(t, err)
	assert.False(t, signalSent, "no signal should be sent when PID belongs to a different binary")
}

func TestProcess_IsAlive_RunnerPathMismatch(t *testing.T) {
	t.Parallel()

	// The process exists and responds to Signal(0), but the binary at the PID
	// doesn't match runnerPath. IsAlive should return false.
	p := &Process{
		pid:        os.Getpid(),
		runnerPath: "/usr/bin/definitely-not-this-binary",
		deps: processDeps{
			findProcess: func(_ int) (*os.Process, error) {
				return os.FindProcess(os.Getpid())
			},
		},
	}

	assert.False(t, p.IsAlive())
}

func TestRunnerCommand_ProcessNameVisibleInProc(t *testing.T) {
	t.Parallel()

	sleep, err := exec.LookPath("sleep")
	require.NoError(t, err)
	sleep, err = filepath.EvalSymlinks(sleep)
	require.NoError(t, err)

	cmd := runnerCommand(sleep, "test-vm-runner", []byte("30"))
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	// Start can return before the child has finished execve; wait until the
	// new argv is visible.
	path := filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "cmdline")
	var args []string
	require.Eventually(t, func() bool {
		cmdline, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		args = strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
		return len(args) == 2
	}, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"test-vm-runner", "30"}, args)
	// Process identity checks use /proc/<pid>/exe, which still names the binary.
	assert.True(t, isExpectedProcess(cmd.Process.Pid, sleep))
}

func TestSpawnProcess_SymlinkedRunnerParentStaysAlive(t *testing.T) {
	t.Setenv(fakeRunnerEnv, "1")

	self, err := os.Executable()
	require.NoError(t, err)

	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	require.NoError(t, os.MkdirAll(filepath.Join(realDir, "sub"), 0o700))
	require.NoError(t, os.Symlink(self, filepath.Join(realDir, runnerBinaryName)))
	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(filepath.Join(realDir, "sub"), link))

	proc, err := SpawnProcess(context.Background(), Config{
		// The kernel follows link before interpreting "..".
		RunnerPath: link + "/../" + runnerBinaryName,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = proc.cmd.Process.Kill() })
	require.True(t, proc.IsAlive(), "runner reached via symlinked parent must be reported alive")
	require.NoError(t, proc.Stop(t.Context()))
	assert.False(t, proc.IsAlive())
}
