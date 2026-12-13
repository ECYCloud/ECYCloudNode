package limiter

import (
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// limitLogInterval 内同一节点、同一用户、同一来源的同一种超限日志只记一条。
// 超限账号反复重连时每次都会被拒，不限频会把有用的日志挤出 journald 的容量上限。
const limitLogInterval = time.Minute

type limitLogEntry struct {
	logged     time.Time
	suppressed int
	entry      *log.Entry
	msg        string
}

var limitLogs = struct {
	sync.Mutex
	entries   map[string]*limitLogEntry
	lastSweep time.Time
}{entries: make(map[string]*limitLogEntry)}

// WarnLimited 按 msg 与 key（调用方拼入节点标签、用户与来源 IP）限频输出警告。
// 间隔内被省略的条数以 suppressed 字段输出：同一来源再次出现时随新日志输出，
// 不再出现的来源在清理时单独补记一条，清理后记录即删除，表的大小只随最近两个间隔内的来源数变化。
func WarnLimited(entry *log.Entry, key, msg string) {
	now := time.Now()
	key = msg + "|" + key
	var pending []*limitLogEntry
	limitLogs.Lock()
	if now.Sub(limitLogs.lastSweep) > limitLogInterval {
		limitLogs.lastSweep = now
		for k, e := range limitLogs.entries {
			if k != key && now.Sub(e.logged) > limitLogInterval {
				if e.suppressed > 0 {
					pending = append(pending, e)
				}
				delete(limitLogs.entries, k)
			}
		}
	}
	e, ok := limitLogs.entries[key]
	if ok && now.Sub(e.logged) < limitLogInterval {
		e.suppressed++
		limitLogs.Unlock()
		flushSuppressed(pending)
		return
	}
	suppressed := 0
	if ok {
		suppressed = e.suppressed
	}
	limitLogs.entries[key] = &limitLogEntry{logged: now, entry: entry, msg: msg}
	limitLogs.Unlock()
	flushSuppressed(pending)
	if suppressed > 0 {
		entry = entry.WithField("suppressed", suppressed)
	}
	entry.Warn(msg)
}

func flushSuppressed(pending []*limitLogEntry) {
	for _, e := range pending {
		e.entry.WithField("suppressed", e.suppressed).Warn(e.msg)
	}
}
