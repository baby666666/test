package native

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The subprocess fixture only creates descendants of this test binary. Its
// child holds stdout open and updates a private pulse file, like a native
// wrapper whose child can outlive the parent and continue configuration work.
func TestNativeProcessHelper(t *testing.T) {
	marker := -1
	for i, arg := range os.Args {
		if arg == "--native-process-fixture" {
			marker = i
			break
		}
	}
	if marker < 0 {
		return
	}
	if len(os.Args) != marker+3 {
		os.Exit(2)
	}
	role, dir := os.Args[marker+1], os.Args[marker+2]
	if role == "parent" {
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		if os.WriteFile(filepath.Join(dir, "parent.pid"), []byte(strconv.Itoa(os.Getpid())), 0600) != nil {
			os.Exit(2)
		}
		child := exec.Command(exe, "-test.run=^TestNativeProcessHelper$", "--", "--native-process-fixture", "child", dir)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if child.Start() != nil {
			os.Exit(2)
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	if role != "child" {
		os.Exit(2)
	}
	if os.WriteFile(filepath.Join(dir, "child.pid"), []byte(strconv.Itoa(os.Getpid())), 0600) != nil {
		os.Exit(2)
	}
	for i := 0; ; i++ {
		if os.WriteFile(filepath.Join(dir, "pulse"), []byte(strconv.Itoa(i)), 0600) != nil {
			os.Exit(2)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func fixturePID(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(string(b))
	return n
}

func stopFixturePID(pid int, dir string) {
	if pid <= 0 {
		return
	}
	// In failure cleanup, only target a still-identifiable process belonging to
	// this unique temporary fixture. Never target a recycled unrelated PID.
	cmdline, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if strings.Contains(string(cmdline), dir) && strings.Contains(string(cmdline), "--native-process-fixture") {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

func TestNativeCancellationStopsChildAndReleasesPipes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native router process-group fixture uses Linux /proc")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() {
		stopFixturePID(fixturePID(filepath.Join(dir, "child.pid")), dir)
		stopFixturePID(fixturePID(filepath.Join(dir, "parent.pid")), dir)
	}()
	finished := make(chan error, 1)
	go func() {
		_, err := execRunner(ctx, exe, "-test.run=^TestNativeProcessHelper$", "--", "--native-process-fixture", "parent", dir)
		finished <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for fixturePID(filepath.Join(dir, "child.pid")) == 0 {
		select {
		case err := <-finished:
			t.Fatal("fixture exited before creating its child", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture child did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	childPID := fixturePID(filepath.Join(dir, "child.pid"))
	started := time.Now()
	cancel()
	select {
	case err = <-finished:
		if err == nil {
			t.Fatal("cancellation was reported as success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("native wrapper cancellation did not release inherited pipes")
	}
	if time.Since(started) > 3*time.Second {
		t.Fatal("native cancellation exceeded its bounded wait")
	}
	// An orphaned zombie may await the container's init reaper; it cannot do
	// configuration work. A live or sleeping descendant is a cancellation bug.
	for time.Now().Before(deadline) {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(childPID) + "/stat")
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		end := strings.LastIndexByte(string(stat), ')')
		if end >= 0 && len(stat) > end+2 && stat[end+2] == 'Z' {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("native child remained alive after context cancellation")
}
