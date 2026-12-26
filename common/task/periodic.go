// Package task 提供各协议服务共用的周期任务。
package task

import (
	"sync"
	"time"
)

// Periodic 启动后立即执行一次，之后每隔 Interval 执行一次；Execute 返回错误即停止。
// 不使用内核的同名组件：它启动后要等满一个 Interval 才首次执行，会推迟启动与恢复后的证书检查和解锁检测。
type Periodic struct {
	Interval time.Duration
	Execute  func() error

	access  sync.Mutex
	timer   *time.Timer
	running bool
}

// Start 同步执行首次任务；已在运行时直接返回。
func (t *Periodic) Start() error {
	t.access.Lock()
	if t.running {
		t.access.Unlock()
		return nil
	}
	t.running = true
	t.access.Unlock()
	return t.run()
}

func (t *Periodic) run() error {
	t.access.Lock()
	running := t.running
	t.access.Unlock()
	if !running {
		return nil
	}

	err := t.Execute()

	t.access.Lock()
	defer t.access.Unlock()
	if err != nil {
		t.running = false
		return err
	}
	if t.running {
		t.timer = time.AfterFunc(t.Interval, func() { _ = t.run() })
	}
	return nil
}

// Close 停止后续执行，不等待正在进行的那次。
func (t *Periodic) Close() error {
	t.access.Lock()
	defer t.access.Unlock()
	t.running = false
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	return nil
}
