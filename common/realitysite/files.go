package realitysite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	filesVersion = "2.1.1-stable"
	filesURL     = "https://github.com/gtsteffaniak/filebrowser/releases/download/v" + filesVersion + "/linux-%s-filebrowser"
	filesMaxSize = 128 << 20

	siteDir    = "/var/lib/ECYCloudNode-site"
	filesBin   = siteDir + "/filebrowser"
	configPath = siteDir + "/config.yaml"
	// Password of the file storage account "admin"
	passwordPath = siteDir + "/password"
	// The file storage app runs as an unprivileged user and can write only to this directory
	dataDir    = siteDir + "/data"
	socketPath = dataDir + "/web.sock"

	filesRetryMin = 10 * time.Second
	filesRetryMax = time.Hour
)

// The releases have no checksum file, so update these values whenever the version changes
var filesSHA256 = map[string]string{
	"amd64": "f284e06101bfe2bc8f3a84baf4b51e7d7cb6cbe5ae606dcfb824871a6645b881",
	"arm64": "f642d047c96bf48608357995920a2f7ab9f63a75af33cdcae4c82e7b122910ac",
}

const filesConfig = `http:
  socket: ` + socketPath + `
server:
  disableUpdateCheck: true
  numImageProcessors: 1
  cacheDir: ` + dataDir + `/cache
  database:
    path: ` + dataDir + `/files.db
  logging:
    - levels: "error"
      noColors: true
  sources:
    - path: ` + dataDir + `/files
      config:
        defaultEnabled: true
auth:
  methods:
    password:
      enabled: true
      signup: false
`

// files is the file storage app shared by all sites in this process. It starts with the first site and stops with the last one
var files filesProcess

type filesProcess struct {
	mu     sync.Mutex
	users  int
	cancel context.CancelFunc
	done   chan struct{}
}

func (p *filesProcess) acquire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users++
	if p.users > 1 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	previous := p.done
	done := make(chan struct{})
	p.cancel, p.done = cancel, done
	go func() {
		defer close(done)
		if previous != nil {
			<-previous
		}
		superviseFiles(ctx)
	}()
}

func (p *filesProcess) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users--
	if p.users == 0 {
		p.cancel()
	}
}

func superviseFiles(ctx context.Context) {
	logger := log.WithField("module", "reality-site")
	sum, ok := filesSHA256[runtime.GOARCH]
	if runtime.GOOS != "linux" || !ok {
		logger.Warnf("REALITY site page is not available on %s/%s", runtime.GOOS, runtime.GOARCH)
		return
	}
	retry := filesRetryMin
	for ctx.Err() == nil {
		started := time.Now()
		err := prepareFiles(ctx, sum)
		if err == nil {
			err = runFiles(ctx)
		}
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > 10*time.Minute {
			retry = filesRetryMin
		}
		logger.Warnf("REALITY site page is unavailable, users are not affected, retry in %s: %v", retry, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
		retry = min(2*retry, filesRetryMax)
	}
}

func prepareFiles(ctx context.Context, sum string) error {
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		return err
	}
	for _, dir := range []string{dataDir, dataDir + "/files", dataDir + "/cache"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		// The app owns this directory, so change the owner of the link itself and never follow a symlink it may have placed here
		if err := os.Lchown(dir, filesUID, filesGID); err != nil {
			return err
		}
	}
	if err := os.WriteFile(configPath, []byte(filesConfig), 0o644); err != nil {
		return err
	}
	if _, err := os.Stat(passwordPath); errors.Is(err, fs.ErrNotExist) {
		if err := os.WriteFile(passwordPath, []byte(rand.Text()+"\n"), 0o600); err != nil {
			return err
		}
	}
	// A socket left by an unclean exit would keep the new process from listening
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if current, err := fileSHA256(filesBin); err == nil && current == sum {
		return nil
	}
	return downloadFiles(ctx, sum)
}

func downloadFiles(ctx context.Context, sum string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(filesURL, runtime.GOARCH), nil)
	if err != nil {
		return err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download file storage: %s", response.Status)
	}
	temp, err := os.CreateTemp(filepath.Dir(filesBin), "download-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	hash := sha256.New()
	_, err = io.Copy(io.MultiWriter(temp, hash), io.LimitReader(response.Body, filesMaxSize))
	if err = errors.Join(err, temp.Chmod(0o755), temp.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != sum {
		return errors.New("file storage checksum mismatch")
	}
	return os.Rename(temp.Name(), filesBin)
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func filesPassword() (string, error) {
	data, err := os.ReadFile(passwordPath)
	return strings.TrimSpace(string(data)), err
}
