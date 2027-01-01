package realitysite

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// The file storage app runs as nobody
const (
	filesUID = 65534
	filesGID = 65534
)

// runFiles runs the file storage app until it exits or ctx is done
func runFiles(ctx context.Context) error {
	password, err := filesPassword()
	if err != nil {
		return err
	}
	// Pdeathsig fires when the thread that created the child exits, so lock the thread or the app would be killed early
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cmd := exec.CommandContext(ctx, filesBin, "-c", configPath)
	cmd.Dir = dataDir
	// Do not inherit the environment of the node process, it contains DNS credentials
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + dataDir,
		"GOMEMLIMIT=48MiB",
		"GOMAXPROCS=1",
		"FILEBROWSER_ADMIN_PASSWORD=" + password,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: filesUID, Gid: filesGID},
		Pdeathsig:  syscall.SIGKILL,
		Setpgid:    true,
	}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	// When memory runs out, the system kills the file storage app first and leaves the node alone
	_ = os.WriteFile("/proc/"+strconv.Itoa(cmd.Process.Pid)+"/oom_score_adj", []byte("1000"), 0o644)
	return cmd.Wait()
}
