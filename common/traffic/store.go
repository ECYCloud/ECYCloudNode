package traffic

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	bolt "github.com/sagernet/bbolt"
)

var totalsBucket = []byte("totals")
var reportBucket = []byte("report")
var reportKey = []byte("pending")
var cursorKey = []byte("cursor")
var confirmedKey = []byte("confirmed")
var historyBucket = []byte("confirmed_reports")
var historyTimesBucket = []byte("confirmed_report_times")
var initializedKey = []byte("initialized")

// 面板回滚到比 historyRetention 更早的进度后，本节点不再有可补报的存档。
const historyRetention = 3 * 24 * time.Hour

// 空闲页不足 compactMinFree 或不到文件一半时不重写文件。
const compactMinFree = 16 << 20

// 空闲页表不随提交写盘：清理存档后它有数十万项，每秒提交都要整份重写。
var dbOptions = &bolt.Options{Timeout: time.Second, NoFreelistSync: true}

// maxReportUsers 是面板每份流量报告接受的账户数上限。
const maxReportUsers = 1000

type Usage struct {
	UID      int    `json:"user_id"`
	Upload   int64  `json:"u"`
	Download int64  `json:"d"`
	Identity string `json:"traffic_identity,omitempty"`
}

type Report struct {
	ID               string  `json:"report_id"`
	PreviousID       string  `json:"previous_report_id"`
	Data             []Usage `json:"data"`
	Receipt          string  `json:"receipt,omitempty"`
	ReconcileReceipt string  `json:"reconcile_receipt,omitempty"`
}

// flushInterval 是内存中累加的流量写入数据库的间隔；断电或进程被强杀时最多丢失这段时间内的计数。
const flushInterval = 10 * time.Second

type Store struct {
	db        *bolt.DB
	mu        sync.Mutex
	pending   map[string][2]int64
	err       error
	closed    bool
	dbMu      sync.RWMutex
	flushMu   sync.Mutex
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func Open(path string) (*Store, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("invalid traffic state directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("invalid traffic state file")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_ = os.Remove(path + compactSuffix)
	db, err := bolt.Open(path, 0600, dbOptions)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		db.Close()
		return nil, err
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(totalsBucket); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(historyBucket); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(deferredBucket); err != nil {
			return err
		}
		times, err := tx.CreateBucketIfNotExists(historyTimesBucket)
		if err != nil {
			return err
		}
		// 没有时间的存档写入时间未知，从现在起计，保证不会提前清掉保留期内的存档。
		now := encodeTime(deferredNow())
		if err := tx.Bucket(historyBucket).ForEach(func(key, _ []byte) error {
			if times.Get(key) != nil {
				return nil
			}
			return times.Put(key, now)
		}); err != nil {
			return err
		}
		metadata, err := tx.CreateBucketIfNotExists(reportBucket)
		if err != nil {
			return err
		}
		if metadata.Get([]byte("ledger")) != nil || metadata.Get([]byte("sequence")) != nil ||
			tx.Bucket([]byte("queued")) != nil || tx.Bucket([]byte("queued_users")) != nil || tx.Bucket([]byte("legacy")) != nil {
			return fmt.Errorf("traffic ledger requires offline conversion with tools/traffic-revert before starting")
		}
		// 兼容面板先升级：旧节点已归档的隔离确认也要在首次升级时收集。
		if metadata.Get([]byte("deferred_indexed")) == nil {
			if err := tx.Bucket(historyBucket).ForEach(func(_, data []byte) error {
				var report Report
				if err := json.Unmarshal(data, &report); err != nil {
					return err
				}
				return rememberDeferred(tx, &report, report.Receipt)
			}); err != nil {
				return err
			}
			return metadata.Put([]byte("deferred_indexed"), []byte{1})
		}
		return nil
	}); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, pending: make(map[string][2]int64), stop: make(chan struct{}), done: make(chan struct{})}
	go s.flushLoop()
	return s, nil
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() { close(s.stop) })
	<-s.done
	// 先拒收再写最后一批，已接受的记录不会落在最后一次落盘之后
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	err := s.flush()
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	return errors.Join(err, s.db.Close())
}

func (s *Store) view(fn func(*bolt.Tx) error) error {
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	return s.db.View(fn)
}

func (s *Store) update(fn func(*bolt.Tx) error) error {
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	return s.db.Update(fn)
}

func (s *Store) flushLoop() {
	defer close(s.done)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			// 失败原因留在 s.err，由后续 Record 返回给连接
			_ = s.flush()
		}
	}
}

func (s *Store) NeedsInitialization() (bool, error) {
	var needed bool
	err := s.view(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(reportBucket)
		key, _ := tx.Bucket(totalsBucket).Cursor().First()
		needed = bucket.Get(initializedKey) == nil && bucket.Get(confirmedKey) == nil &&
			bucket.Get(reportKey) == nil && key == nil
		return nil
	})
	return needed, err
}

// Initialize 只为尚未开始记流量的空文件建立起点，禁止改写已有待报。
func (s *Store) Initialize(id string) error {
	if id != "" {
		decoded, err := hex.DecodeString(id)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != id {
			return fmt.Errorf("invalid initial traffic confirmation")
		}
	}
	return s.update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(reportBucket)
		key, _ := tx.Bucket(totalsBucket).Cursor().First()
		if bucket.Get(initializedKey) != nil || bucket.Get(confirmedKey) != nil || bucket.Get(reportKey) != nil || key != nil {
			return fmt.Errorf("traffic state is already in use")
		}
		if err := bucket.Put(confirmedKey, []byte(id)); err != nil {
			return err
		}
		return bucket.Put(initializedKey, []byte{1})
	})
}

func (s *Store) Confirmed() (string, error) {
	var id string
	err := s.view(func(tx *bolt.Tx) error {
		id = string(tx.Bucket(reportBucket).Get(confirmedKey))
		return nil
	})
	return id, err
}

func (s *Store) RecoverAfter(id string) (*Report, error) {
	var report *Report
	err := s.view(func(tx *bolt.Tx) error {
		data := tx.Bucket(historyBucket).Get([]byte("after:" + id))
		if data == nil {
			return fmt.Errorf("panel traffic progress differs; required confirmed report is unavailable locally")
		}
		if err := json.Unmarshal(data, &report); err != nil {
			return err
		}
		if err := validateReport(report); err != nil {
			return err
		}
		if report.PreviousID != id || report.Receipt == "" {
			return fmt.Errorf("invalid confirmed traffic history")
		}
		if data := tx.Bucket(deferredBucket).Get([]byte(report.ID)); data != nil {
			var held DeferredReport
			if err := json.Unmarshal(data, &held); err != nil {
				return err
			}
			if len(held.Proofs) != 0 {
				return fmt.Errorf("deferred traffic receipts require reconciliation")
			}
			// 再次恢复只能重放隔离后的处置，不能回到隔离前重新扣量。
			report.Receipt = held.Confirmation
		}
		return nil
	})
	return report, err
}

func (s *Store) Record(uid int, upload, download int64, identity ...string) error {
	if uid <= 0 || upload < 0 || download < 0 || upload > math.MaxInt64-download {
		return fmt.Errorf("invalid traffic record")
	}
	if upload == 0 && download == 0 {
		return nil
	}
	if len(identity) > 1 || (len(identity) == 1 && len(identity[0]) > 40) {
		return fmt.Errorf("invalid traffic identity")
	}
	key := usageKey(uid, "")
	if len(identity) == 1 {
		key = usageKey(uid, identity[0])
	}
	// 只在内存累加，由 flushLoop 合并写库：逐条提交会让每个数据块都等两次 fdatasync
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("traffic state is closed")
	}
	if s.err != nil {
		return s.err
	}
	total := s.pending[string(key)]
	if upload > math.MaxInt64-total[0] || download > math.MaxInt64-total[1] {
		return fmt.Errorf("traffic counter overflow")
	}
	s.pending[string(key)] = [2]int64{total[0] + upload, total[1] + download}
	return nil
}

// flush 把内存中累加的流量并进一次提交；失败时放回内存等下次重试，期间 Record 返回该错误。
func (s *Store) flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.mu.Lock()
	if len(s.pending) == 0 {
		s.mu.Unlock()
		return nil
	}
	batch := s.pending
	s.pending = make(map[string][2]int64)
	s.mu.Unlock()
	err := s.update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(totalsBucket)
		for key, added := range batch {
			up, down, err := decodeTotals(bucket.Get([]byte(key)))
			if err != nil {
				return err
			}
			// 加上库内累计后才溢出的部分不入账，也不能拖住同批其它账户
			if added[0] > math.MaxInt64-up || added[1] > math.MaxInt64-down {
				continue
			}
			if err := bucket.Put([]byte(key), encodeTotals(up+added[0], down+added[1])); err != nil {
				return err
			}
		}
		return nil
	})
	s.mu.Lock()
	if err != nil {
		for key, added := range batch {
			total := s.pending[key]
			s.pending[key] = [2]int64{total[0] + added[0], total[1] + added[1]}
		}
	}
	s.err = err
	s.mu.Unlock()
	return err
}

func (s *Store) Pending() (*Report, error) {
	if err := s.flush(); err != nil {
		return nil, err
	}
	var report *Report
	err := s.update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(reportBucket)
		if data := bucket.Get(reportKey); data != nil {
			if err := json.Unmarshal(data, &report); err != nil {
				return fmt.Errorf("invalid pending traffic report: %w", err)
			}
			if err := validateReport(report); err != nil {
				return err
			}
			if report.PreviousID != string(bucket.Get(confirmedKey)) {
				return fmt.Errorf("pending traffic report does not follow confirmation")
			}
			return nil
		}
		var usage []Usage
		var total int64
		cursor := tx.Bucket(totalsBucket).Cursor()
		var key, value []byte
		if last := bucket.Get(cursorKey); last != nil {
			if len(last) < 8 || len(last) > 48 {
				return fmt.Errorf("invalid traffic cursor")
			}
			key, value = cursor.Seek(last)
			if string(key) == string(last) {
				key, value = cursor.Next()
			}
		} else {
			key, value = cursor.First()
		}
		if key == nil {
			key, value = cursor.First()
		}
		first := string(key)
		var lastKey []byte
		seen := make(map[int]bool)
		for key != nil {
			if len(key) < 8 || len(key) > 48 {
				return fmt.Errorf("invalid traffic account key")
			}
			up, down, err := decodeTotals(value)
			if err != nil {
				return err
			}
			if up > math.MaxInt64-down {
				return fmt.Errorf("traffic counter overflow")
			}
			uid := binary.BigEndian.Uint64(key[:8])
			if uid == 0 || uid > uint64(math.MaxInt) {
				return fmt.Errorf("invalid traffic account key")
			}
			// 同一编号的不同身份分批上报，下一批从尚未处理的身份继续。
			if seen[int(uid)] || total > math.MaxInt64-up-down {
				break
			}
			total += up + down
			usage = append(usage, Usage{UID: int(uid), Upload: up, Download: down, Identity: string(key[8:])})
			seen[int(uid)] = true
			lastKey = append(lastKey[:0], key...)
			if len(usage) == maxReportUsers {
				break
			}
			key, value = cursor.Next()
			if key == nil {
				key, value = cursor.First()
			}
			if string(key) == first {
				break
			}
		}
		if len(usage) == 0 {
			return nil
		}
		sort.Slice(usage, func(i, j int) bool { return usage[i].UID < usage[j].UID })
		if err := bucket.Put(cursorKey, lastKey); err != nil {
			return err
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		report = &Report{ID: hex.EncodeToString(id[:]), PreviousID: string(bucket.Get(confirmedKey)), Data: usage}
		if err := validateReport(report); err != nil {
			return err
		}
		data, err := json.Marshal(report)
		if err != nil {
			return err
		}
		return bucket.Put(reportKey, data)
	})
	return report, err
}

// PendingBatches 返回报完当前全部待报账户需要的报告份数。
func (s *Store) PendingBatches() (int, error) {
	if err := s.flush(); err != nil {
		return 0, err
	}
	var keys int
	err := s.view(func(tx *bolt.Tx) error {
		keys = tx.Bucket(totalsBucket).Stats().KeyN
		return nil
	})
	return (keys + maxReportUsers - 1) / maxReportUsers, err
}

func (s *Store) Confirm(id string, receipt ...string) error {
	if err := s.flush(); err != nil {
		return err
	}
	err := s.update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(reportBucket)
		var report Report
		if err := json.Unmarshal(bucket.Get(reportKey), &report); err != nil || report.ID != id {
			return fmt.Errorf("traffic confirmation does not match pending report")
		}
		if err := validateReport(&report); err != nil {
			return err
		}
		if report.PreviousID != string(bucket.Get(confirmedKey)) {
			return fmt.Errorf("pending traffic report does not follow confirmation")
		}
		if len(receipt) > 0 && receipt[0] != "" {
			if err := rememberDeferred(tx, &report, receipt[0]); err != nil {
				return err
			}
			report.Receipt = receipt[0]
			data, err := json.Marshal(report)
			if err != nil {
				return err
			}
			key := []byte("after:" + report.PreviousID)
			if err := tx.Bucket(historyBucket).Put(key, data); err != nil {
				return err
			}
			if err := tx.Bucket(historyTimesBucket).Put(key, encodeTime(deferredNow())); err != nil {
				return err
			}
		}
		totals := tx.Bucket(totalsBucket)
		for _, u := range report.Data {
			key := usageKey(u.UID, u.Identity)
			up, down, err := decodeTotals(totals.Get(key))
			if err != nil || up < u.Upload || down < u.Download {
				return fmt.Errorf("traffic totals do not cover pending report")
			}
			if up == u.Upload && down == u.Download {
				if err := totals.Delete(key); err != nil {
					return err
				}
			} else if err := totals.Put(key, encodeTotals(up-u.Upload, down-u.Download)); err != nil {
				return err
			}
		}
		if err := bucket.Put(confirmedKey, []byte(report.ID)); err != nil {
			return err
		}
		if err := bucket.Delete(reportKey); err != nil {
			return err
		}
		return pruneHistory(tx)
	})
	if err == nil {
		s.compact()
	}
	return err
}

func pruneHistory(tx *bolt.Tx) error {
	times := tx.Bucket(historyTimesBucket)
	cutoff := deferredNow().Add(-historyRetention).Unix()
	var expired [][]byte
	if err := times.ForEach(func(key, value []byte) error {
		if len(value) != 8 {
			return fmt.Errorf("invalid traffic history time")
		}
		if int64(binary.BigEndian.Uint64(value)) < cutoff {
			expired = append(expired, append([]byte(nil), key...))
		}
		return nil
	}); err != nil {
		return err
	}
	history := tx.Bucket(historyBucket)
	for _, key := range expired {
		if err := history.Delete(key); err != nil {
			return err
		}
		if err := times.Delete(key); err != nil {
			return err
		}
	}
	return nil
}

const compactSuffix = ".compact"

// compact 把数据重写进新文件以归还空闲页占用的磁盘；失败时保留原文件，下次确认后再试。
func (s *Store) compact() {
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	path := s.db.Path()
	stats := s.db.Stats()
	free := int64(stats.FreePageN+stats.PendingPageN) * int64(s.db.Info().PageSize)
	info, err := os.Stat(path)
	if err != nil || free < compactMinFree || free*2 < info.Size() {
		return
	}
	aliases, err := otherNames(path, info)
	if err != nil {
		return
	}
	temporary := path + compactSuffix
	target, err := bolt.Open(temporary, 0600, dbOptions)
	if err != nil {
		return
	}
	if errors.Join(bolt.Compact(target, s.db, compactMinFree), target.Close()) != nil || s.db.Close() != nil {
		_ = os.Remove(temporary)
		return
	}
	// 改面板地址后另一个地址的文件名硬链接到同一文件。换文件前必须先删掉那些名字：
	// 留着会指向旧数据，删掉后再切回该地址时 UpdateAPIHost 会从当前文件重新链接。
	for _, alias := range aliases {
		if err = os.Remove(alias); err != nil {
			break
		}
	}
	if err == nil {
		err = os.Rename(temporary, path)
	}
	if err != nil {
		_ = os.Remove(temporary)
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		// 目录不落盘时，断电后文件名可能仍指向旧文件，丢掉其后的全部提交。
		_ = dir.Sync()
		_ = dir.Close()
	}
	if db, err := bolt.Open(path, 0600, dbOptions); err == nil {
		s.db = db
	}
}

func otherNames(path string, info os.FileInfo) ([]string, error) {
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.Name() == filepath.Base(path) {
			continue
		}
		if other, err := entry.Info(); err == nil && os.SameFile(info, other) {
			names = append(names, filepath.Join(dir, entry.Name()))
		}
	}
	return names, nil
}

func encodeTime(t time.Time) []byte {
	data := make([]byte, 8)
	binary.BigEndian.PutUint64(data, uint64(t.Unix()))
	return data
}

func validateReport(report *Report) error {
	if report == nil || report.ReconcileReceipt != "" || len(report.ID) != 32 || len(report.Data) == 0 || len(report.Data) > maxReportUsers {
		return fmt.Errorf("invalid pending traffic report")
	}
	decoded, err := hex.DecodeString(report.ID)
	if err != nil || hex.EncodeToString(decoded) != report.ID {
		return fmt.Errorf("invalid pending traffic report")
	}
	if report.PreviousID != "" {
		decoded, err := hex.DecodeString(report.PreviousID)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != report.PreviousID || report.PreviousID == report.ID {
			return fmt.Errorf("invalid previous traffic report")
		}
	}
	lastUID := 0
	var total int64
	for _, u := range report.Data {
		if u.UID <= lastUID || len(u.Identity) > 40 || u.Upload < 0 || u.Download < 0 || (u.Upload == 0 && u.Download == 0) ||
			u.Upload > math.MaxInt64-u.Download || total > math.MaxInt64-u.Upload-u.Download {
			return fmt.Errorf("invalid pending traffic report")
		}
		total += u.Upload + u.Download
		lastUID = u.UID
	}
	return nil
}

func usageKey(uid int, identity string) []byte {
	key := make([]byte, 8+len(identity))
	binary.BigEndian.PutUint64(key[:8], uint64(uid))
	copy(key[8:], identity)
	return key
}

func decodeTotals(data []byte) (int64, int64, error) {
	if data == nil {
		return 0, 0, nil
	}
	if len(data) != 16 {
		return 0, 0, fmt.Errorf("invalid traffic totals")
	}
	up := binary.BigEndian.Uint64(data[:8])
	down := binary.BigEndian.Uint64(data[8:])
	if up > math.MaxInt64 || down > math.MaxInt64 {
		return 0, 0, fmt.Errorf("invalid traffic totals")
	}
	return int64(up), int64(down), nil
}

func encodeTotals(up, down int64) []byte {
	data := make([]byte, 16)
	binary.BigEndian.PutUint64(data[:8], uint64(up))
	binary.BigEndian.PutUint64(data[8:], uint64(down))
	return data
}
