package hysteria2

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ECYCloud/ECYCloudNode/common/limiter"
	log "github.com/sirupsen/logrus"
)

// authID 是 Authenticate 交还给内核的连接标识。内核只把它原样回传给各个回调，
// 自身不解析内容，因此把来源地址编进去；否则不带地址的回调（LogTraffic）无法
// 区分同一凭据下的多条连接，第三方按出口 IP 计的名额就定位不到。
func authID(cred, host string, uid ...int) string {
	id := cred + "|" + host
	if len(uid) > 0 {
		id = "uid:" + strconv.Itoa(uid[0]) + "|" + id
	}
	return id
}

var connectionSeq atomic.Uint64

// connectionAuthID 给标识加上连接序号：同一凭据可从同一 IP 建多条连接，审计断连标记
// 若按凭据与地址共享，会被另一条连接消费或在它断开时清掉，命中的连接就断不掉。
func connectionAuthID(id string) string {
	return "conn:" + strconv.FormatUint(connectionSeq.Add(1), 10) + "|" + id
}

func stripConnection(id string) string {
	if strings.HasPrefix(id, "conn:") {
		_, id, _ = strings.Cut(id, "|")
	}
	return id
}

func trafficUID(id string) int {
	id = stripConnection(id)
	if strings.HasPrefix(id, "kick:") {
		_, id, _ = strings.Cut(id, "|")
	}
	if strings.HasPrefix(id, "acct:") {
		_, id, _ = strings.Cut(id, "|")
	}
	prefix, _, ok := strings.Cut(id, "|")
	if !ok || !strings.HasPrefix(prefix, "uid:") {
		return 0
	}
	uid, _ := strconv.Atoi(strings.TrimPrefix(prefix, "uid:"))
	return uid
}

// splitAuthID 从连接标识拆回凭据与来源地址。按最后一个分隔符切分：IPv6 地址不含
// "|"，而凭据理论上可能含，从右侧拆才不会把凭据截断。旧格式（无分隔符）退化为
// 只有凭据，此时按无地址处理。
func splitAuthID(id string) (cred, host string) {
	id = stripConnection(id)
	if strings.HasPrefix(id, "kick:") {
		_, id, _ = strings.Cut(id, "|")
	}
	if strings.HasPrefix(id, "acct:") {
		_, id, _ = strings.Cut(id, "|")
	}
	if trafficUID(id) > 0 {
		_, id, _ = strings.Cut(id, "|")
	}
	if i := strings.LastIndex(id, "|"); i >= 0 {
		return id[:i], id[i+1:]
	}
	return id, ""
}

func accountAuthID(cred, host string, user userRecord) string {
	identity := ""
	if user.TrafficIdentity != "" {
		identity = "acct:" + user.TrafficIdentity + "|"
	}
	return "kick:" + strconv.FormatUint(user.KickVersion, 10) + "|" + identity + authID(cred, host, user.UID)
}

func trafficIdentity(id string) string {
	id = stripConnection(id)
	if strings.HasPrefix(id, "kick:") {
		_, id, _ = strings.Cut(id, "|")
	}
	prefix, _, _ := strings.Cut(id, "|")
	if strings.HasPrefix(prefix, "acct:") {
		return strings.TrimPrefix(prefix, "acct:")
	}
	return ""
}

func authKickVersion(id string) uint64 {
	id = stripConnection(id)
	if !strings.HasPrefix(id, "kick:") {
		return 0
	}
	prefix, _, _ := strings.Cut(id, "|")
	version, _ := strconv.ParseUint(strings.TrimPrefix(prefix, "kick:"), 10, 64)
	return version
}

// hyAuthenticator implements server.Authenticator and performs user lookup
// and local device limit enforcement based on SSPanel's UUID.
type hyAuthenticator struct {
	svc *Hysteria2Service
}

func (a *hyAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (bool, string) {
	logger := log.NewEntry(log.StandardLogger())
	if a.svc != nil && a.svc.logger != nil {
		logger = a.svc.logger
	}

	host := addr.String()
	if h, _, err := net.SplitHostPort(addr.String()); err == nil {
		host = h
	}

	// 未认证的失败谁都能触发，按 Warn 记会被拿来刷日志
	if auth == "" {
		logger.WithField("remote", host).Debug("Hysteria2 auth failed: empty auth string")
		return false, ""
	}

	a.svc.mu.Lock()

	// 官方客户端按设备标识占名额，换网络不重复占用；第三方仍按出口 IP
	slot, user, ok := a.svc.slot(auth, host)
	if !ok {
		a.svc.mu.Unlock()
		logger.WithFields(log.Fields{
			"remote": host,
		}).Debug("Hysteria2 auth failed: unknown UUID")
		return false, ""
	}
	a.svc.mu.Unlock()
	allowed := a.svc.globalChecker.CheckCurrent(user.UID, slot, limiter.UserInfo{KickVersion: user.KickVersion, ValidUntil: user.ValidUntil, OverLimitGrace: user.OverLimitGrace}, true, func() (int, bool) {
		return a.svc.currentDeviceLimit(auth, host, user.KickVersion)
	}, a.svc.tag)
	if !allowed {
		a.svc.releaseOnline(accountAuthID(auth, host, user))
		if _, authorized := a.svc.currentDeviceLimit(auth, host, user.KickVersion); authorized {
			limiter.WarnLimited(logger.WithFields(log.Fields{
				"uid":         user.UID,
				"deviceLimit": user.DeviceLimit,
				"remote":      host,
			}), fmt.Sprintf("%s|%d|%s", a.svc.tag, user.UID, host), "Hysteria2 user exceeded device limit")
		}
		return false, ""
	}
	a.svc.mu.Lock()
	if _, _, ok := a.svc.slot(auth, host, user.KickVersion); !ok {
		a.svc.mu.Unlock()
		return false, ""
	}

	slotSet, ok := a.svc.onlineSlots[auth]
	if !ok {
		slotSet = make(map[string]struct{})
		a.svc.onlineSlots[auth] = slotSet
	}

	// Initialize slotLastActive map for this user if not exists
	activeMap, ok := a.svc.slotLastActive[auth]
	if !ok {
		activeMap = make(map[string]time.Time)
		a.svc.slotLastActive[auth] = activeMap
	}

	allowed, _ = limiter.AdmitDeviceSlot(a.svc.tag, &a.svc.mu, slotSet, activeMap, slot, user.UID, user.DeviceLimit, user.OverLimitGrace, func() (int, bool) {
		_, latest, ok := a.svc.slot(auth, host, user.KickVersion)
		if a.svc.globalChecker.Enforcing() {
			return 0, ok
		}
		return latest.DeviceLimit, ok
	})
	a.svc.mu.Unlock()
	if !allowed {
		limiter.WarnLimited(logger.WithFields(log.Fields{
			"uid":         user.UID,
			"deviceLimit": user.DeviceLimit,
			"remote":      host,
		}), fmt.Sprintf("%s|%d|%s", a.svc.tag, user.UID, host), "Hysteria2 user exceeded device limit")
		return false, ""
	}
	limiter.NoteClientIP(user.ClientID, host)

	id := connectionAuthID(accountAuthID(auth, host, user))
	a.svc.trackConnection(auth, id)
	return true, id
}

// trackConnection 登记一条已认证连接；内核保证每条认证成功的连接结束时都回调 Disconnect。
func (h *Hysteria2Service) trackConnection(cred, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.connections == nil {
		h.connections = make(map[string]map[string]struct{})
	}
	if h.connections[cred] == nil {
		h.connections[cred] = make(map[string]struct{})
	}
	h.connections[cred][id] = struct{}{}
}

// untrackConnection 注销断开的连接，返回是否还有别的连接占着同一名额：一台设备可同时有多条连接
// （重连时旧连接要等空闲超时才断），只有最后一条断开才能归还名额。调用方须自行持锁。
func (h *Hysteria2Service) untrackConnection(id string) bool {
	cred, host := splitAuthID(id)
	connections := h.connections[cred]
	if _, ok := connections[id]; !ok {
		return false
	}
	delete(connections, id)
	if len(connections) == 0 {
		delete(h.connections, cred)
		return false
	}
	slot := limiter.OnlineKey(h.users[cred].ClientID, host)
	for other := range connections {
		_, otherHost := splitAuthID(other)
		if authKickVersion(other) == authKickVersion(id) && limiter.OnlineKey(h.users[cred].ClientID, otherHost) == slot {
			return true
		}
	}
	return false
}

// slot 解析该凭据在 host 上占用的名额标识，与 Authenticate 同一口径：
// 官方客户端按设备标识占名额，第三方按出口 IP。
// cred 是认证凭据，不是回调传来的连接标识，后者须先经 splitAuthID 拆开。
// 调用方须自行持锁。
func (h *Hysteria2Service) slot(cred, host string, version ...uint64) (string, userRecord, bool) {
	user, ok := h.users[cred]
	if !ok || (len(version) > 0 && user.KickVersion != version[0]) ||
		(user.ValidUntil != 0 && time.Now().Unix() >= user.ValidUntil) {
		return "", user, false
	}
	return limiter.OnlineKey(user.ClientID, host), user, true
}

func (h *Hysteria2Service) currentDeviceLimit(cred, host string, version uint64) (int, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, user, ok := h.slot(cred, host, version)
	return user.DeviceLimit, ok
}

// ensureOnline 复查并续期该凭据持有的名额，闲置过期但尚有空余名额时重新登记；
// 已被挤出且名额已满返回 false。
func (h *Hysteria2Service) ensureOnline(cred, host string, version ...uint64) bool {
	h.mu.Lock()
	slot, user, ok := h.slot(cred, host, version...)
	if !ok {
		h.mu.Unlock()
		return false
	}
	localLimit := user.DeviceLimit
	if h.globalChecker.Enforcing() {
		localLimit = 0
	}
	online, due := limiter.EnsureDeviceSlot(h.tag, h.onlineSlots, h.slotLastActive, cred, slot, user.UID, localLimit, user.OverLimitGrace)
	h.mu.Unlock()

	if !online {
		return false
	}
	if !due {
		return true
	}
	// 全局（跨节点）限制：涉及 Redis 访问，必须在锁外执行
	if h.globalChecker.CheckCurrent(user.UID, slot, limiter.UserInfo{KickVersion: user.KickVersion, ValidUntil: user.ValidUntil, OverLimitGrace: user.OverLimitGrace}, false, func() (int, bool) {
		return h.currentDeviceLimit(cred, host, user.KickVersion)
	}, h.tag) {
		limiter.NoteClientIP(user.ClientID, host)
		return true
	}
	// 被全局挤出的名额不能留在本地账本继续占位，与 Authenticate 同口径
	h.releaseOnline(accountAuthID(cred, host, user))
	return false
}

// verifyOnline 下行方向（远端→客户端）的复查：只核查不续期。下行流量不能证明客户端
// 仍然存活——客户端异常离线后远端仍可能向残留连接推送数据，据此续期会让离线名额被
// 无限续命、永不释放；但被挤出的设备必须断开，否则大文件下载之类的长连接能一直跑完。
func (h *Hysteria2Service) verifyOnline(cred, host string, version ...uint64) bool {
	h.mu.RLock()

	slot, user, ok := h.slot(cred, host, version...)
	localAllowed := limiter.VerifyDeviceSlot(h.tag, h.slotLastActive[cred], slot, user.UID, user.DeviceLimit, user.OverLimitGrace)
	h.mu.RUnlock()
	if !ok {
		return false
	}
	if h.globalChecker.Enforcing() {
		allowed := h.globalChecker.Verify(user.UID, slot, user.DeviceLimit, limiter.UserInfo{Scope: h.tag, KickVersion: user.KickVersion, ValidUntil: user.ValidUntil, OverLimitGrace: user.OverLimitGrace}, func() (int, bool) {
			return h.currentDeviceLimit(cred, host, user.KickVersion)
		})
		if !allowed || h.globalChecker.Enforcing() {
			return allowed
		}
	}
	return localAllowed
}

// guardOnline 是存活会话的周期性复查入口：名额已被挤出时标记断开，
// 由 LogTraffic 在下一个流量事件通知内核断连（与审计命中共用同一机制）。
func (h *Hysteria2Service) guardOnline(id string) {
	cred, host := splitAuthID(id)
	if cred == "" || host == "" || h.ensureOnline(cred, host, authKickVersion(id)) {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.blockedIDs != nil {
		// 断连标记按连接记：同一凭据下只断被挤掉的那条，不牵连其它在线连接
		h.blockedIDs[id] = true
	}
}

// releaseOnline 清理连接结束时该归还的状态：名额与断连标记。
// 异常离线不会走到这里，由活跃时间过期兜底。
func (h *Hysteria2Service) releaseOnline(id string) {
	cred, host := splitAuthID(id)
	h.mu.Lock()
	defer h.mu.Unlock()

	// 连接没了，断连标记再没有流量事件来消费，就地清掉；否则标记表会随来源地址无限增长
	delete(h.blockedIDs, id)
	if h.untrackConnection(id) {
		return
	}

	slot, _, ok := h.slot(cred, host, authKickVersion(id))
	if !ok {
		return
	}
	delete(h.onlineSlots[cred], slot)
	delete(h.slotLastActive[cred], slot)
}
