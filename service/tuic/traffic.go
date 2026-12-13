package tuic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/option"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/ECYCloud/ECYCloudNode/api"
	"github.com/ECYCloud/ECYCloudNode/common/limiter"
	"github.com/ECYCloud/ECYCloudNode/common/serverstatus"
)

// userKey 是认证后的用户名及各账本的键。TUIC 按 UUID 找用户、再核对密码，键里必须带密码摘要：
// 面板只改密码时旧键随之消失，旧密码建立的会话与流在下一次复查时被断开。
func userKey(u api.UserInfo) string {
	digest := sha256.Sum256([]byte(u.Passwd))
	return u.UUID + "|" + hex.EncodeToString(digest[:8])
}

func (s *TuicService) syncUsers(userInfo *[]api.UserInfo) {
	if userInfo == nil {
		return
	}

	s.globalChecker.SyncUsers(userInfo, s.tag)
	s.mu.Lock()
	defer s.mu.Unlock()
	accountSlots := limiter.ReconcileDeviceSlots(s.onlineSlots, s.slotLastActive, *userInfo, userKey)

	newUsers := make(map[string]userRecord, len(*userInfo))
	authUsers := make([]option.TUICUser, 0, len(*userInfo))
	newRateLimiters := make(map[string]*rate.Limiter)
	accountLimiters := make(map[int]*rate.Limiter)

	var nodeLimit uint64
	if s.nodeInfo != nil {
		nodeLimit = s.nodeInfo.SpeedLimit
	}

	for _, u := range *userInfo {
		if u.UUID == "" {
			continue
		}
		key := userKey(u)

		rec := userRecord{
			ValidUntil:      u.ValidUntil,
			KickVersion:     u.KickVersion,
			UID:             u.UID,
			TrafficIdentity: u.TrafficIdentity,
			ClientID:        u.ClientID,
			DeviceLimit:     u.DeviceLimit,
			OverLimitGrace:  u.OverLimitGrace,
			SpeedLimit:      u.SpeedLimit,
		}
		if old, ok := s.users[key]; ok && old.KickVersion != u.KickVersion {
			delete(s.onlineSlots[key], limiter.OnlineKey(u.ClientID, ""))
			delete(s.slotLastActive[key], limiter.OnlineKey(u.ClientID, ""))
		}
		limiter.ShareAccountSlots(accountSlots, u.UID, u.ClientID, []string{key}, s.onlineSlots, s.slotLastActive)

		limit := determineRate(nodeLimit, u.SpeedLimit)
		var limiter *rate.Limiter
		if limit > 0 {
			if old, ok := s.rateLimiters[key]; ok && old != nil {
				old.SetLimit(rate.Limit(limit))
				old.SetBurst(int(limit))
				limiter = old
			}
			if limiter == nil {
				limiter = rate.NewLimiter(rate.Limit(limit), int(limit))
			}
		}

		if _, ok := newUsers[key]; !ok {
			newUsers[key] = rec
		}
		if shared := accountLimiters[u.UID]; shared != nil {
			limiter = shared
		} else if limiter != nil {
			accountLimiters[u.UID] = limiter
		}

		if limiter != nil {
			newRateLimiters[key] = limiter
		}

		// TUIC user with UUID and password (using Passwd as password)
		password := u.Passwd
		if password == "" {
			password = u.UUID
		}
		authUsers = append(authUsers, option.TUICUser{
			Name:     key,
			UUID:     u.UUID,
			Password: password,
		})
	}

	s.users = newUsers
	s.authUsers = authUsers
	s.rateLimiters = newRateLimiters

	// Log user sync result
	if s.logger != nil {
		s.logger.Infof("TUIC user sync complete: %d auth users configured", len(authUsers))
	}

	for uuid := range s.onlineSlots {
		if _, ok := newUsers[uuid]; !ok {
			delete(s.onlineSlots, uuid)
		}
	}
	// Clean slotLastActive records for removed users
	for uuid := range s.slotLastActive {
		if _, ok := newUsers[uuid]; !ok {
			delete(s.slotLastActive, uuid)
		}
	}
}

// hasUnbuiltAuthUser 报告是否存在运行中的 inbound 还不认识的凭据。
func (s *TuicService) hasUnbuiltAuthUser() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.authUsers {
		if _, ok := s.builtAuthUsers[u.Name]; !ok {
			return true
		}
	}
	return false
}

func (s *TuicService) waitTraffic(uuid string, n int) error {
	s.mu.RLock()
	bucket := s.rateLimiters[uuid]
	s.mu.RUnlock()
	if bucket == nil {
		return nil
	}
	return limiter.WaitN(context.Background(), bucket, n)
}

func (s *TuicService) addTraffic(uid int, up, down int64, identity ...string) error {
	if s.config.DisableUploadTraffic {
		return nil
	}
	return s.apiClient.RecordUserTraffic(uid, up, down, identity...)
}

// slot 解析该凭据在 host 上占用的名额标识：官方客户端按设备标识占名额，换网络不
// 重复占用；第三方仍按出口 IP。登记、续期、归还必须共用它，口径一旦分叉名额就对不上。
// 调用方须自行持锁。
func (s *TuicService) slot(uuid, host string, version ...uint64) (string, userRecord, bool) {
	user, ok := s.users[uuid]
	if !ok || (len(version) > 0 && user.KickVersion != version[0]) ||
		(user.ValidUntil != 0 && time.Now().Unix() >= user.ValidUntil) {
		return "", user, false
	}
	return limiter.OnlineKey(user.ClientID, host), user, true
}

func (s *TuicService) currentDeviceLimit(uuid, host string, version uint64) (int, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, user, ok := s.slot(uuid, host, version)
	return user.DeviceLimit, ok
}

func (s *TuicService) allowConnection(uuid, host string) bool {
	s.mu.Lock()

	slot, user, ok := s.slot(uuid, host)
	if !ok {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()
	allowed := s.globalChecker.CheckCurrent(user.UID, slot, limiter.UserInfo{KickVersion: user.KickVersion, ValidUntil: user.ValidUntil, OverLimitGrace: user.OverLimitGrace}, true, func() (int, bool) {
		return s.currentDeviceLimit(uuid, host, user.KickVersion)
	}, s.tag)
	if !allowed {
		s.releaseOnline(uuid, host, user.KickVersion)
		if _, authorized := s.currentDeviceLimit(uuid, host, user.KickVersion); authorized {
			limiter.WarnLimited(s.logger.WithFields(log.Fields{
				"uid":         user.UID,
				"deviceLimit": user.DeviceLimit,
				"remote":      host,
			}), fmt.Sprintf("%s|%d|%s", s.tag, user.UID, host), "TUIC user exceeded device limit")
		}
		return false
	}
	s.mu.Lock()
	if _, _, ok := s.slot(uuid, host, user.KickVersion); !ok {
		s.mu.Unlock()
		return false
	}

	slots, ok := s.onlineSlots[uuid]
	if !ok {
		slots = make(map[string]struct{})
		s.onlineSlots[uuid] = slots
	}

	// Initialize slotLastActive map for this user if not exists
	activeMap, ok := s.slotLastActive[uuid]
	if !ok {
		activeMap = make(map[string]time.Time)
		s.slotLastActive[uuid] = activeMap
	}

	allowed, _ = limiter.AdmitDeviceSlot(s.tag, &s.mu, slots, activeMap, slot, user.UID, user.DeviceLimit, user.OverLimitGrace, func() (int, bool) {
		_, latest, ok := s.slot(uuid, host, user.KickVersion)
		if s.globalChecker.Enforcing() {
			return 0, ok
		}
		return latest.DeviceLimit, ok
	})
	s.mu.Unlock()
	if !allowed {
		limiter.WarnLimited(s.logger.WithFields(log.Fields{
			"uid":         user.UID,
			"deviceLimit": user.DeviceLimit,
			"remote":      host,
		}), fmt.Sprintf("%s|%d|%s", s.tag, user.UID, host), "TUIC user exceeded device limit")
		return false
	}
	limiter.NoteClientIP(user.ClientID, host)

	return true
}

// ensureOnline 上行方向（客户端→服务端有真实数据）的周期性复查：续期仍持有的名额，
// 闲置过期但尚有空余名额时重新登记；已被挤出且名额已满返回 false，调用方应断开连接。
func (s *TuicService) ensureOnline(uuid, host string, version ...uint64) bool {
	s.mu.Lock()
	slot, user, ok := s.slot(uuid, host, version...)
	if !ok {
		s.mu.Unlock()
		return false
	}
	localLimit := user.DeviceLimit
	if s.globalChecker.Enforcing() {
		localLimit = 0
	}
	online, due := limiter.EnsureDeviceSlot(s.tag, s.onlineSlots, s.slotLastActive, uuid, slot, user.UID, localLimit, user.OverLimitGrace)
	s.mu.Unlock()

	if !online {
		return false
	}
	if !due {
		return true
	}
	// 全局（跨节点）限制：涉及 Redis 访问，必须在锁外执行
	if s.globalChecker.CheckCurrent(user.UID, slot, limiter.UserInfo{KickVersion: user.KickVersion, ValidUntil: user.ValidUntil, OverLimitGrace: user.OverLimitGrace}, false, func() (int, bool) {
		return s.currentDeviceLimit(uuid, host, user.KickVersion)
	}, s.tag) {
		limiter.NoteClientIP(user.ClientID, host)
		return true
	}
	// 被全局挤出的名额不能留在本地账本继续占位，与 allowConnection 同口径
	s.releaseOnline(uuid, host, user.KickVersion)
	return false
}

func (s *TuicService) releaseOnline(uuid, host string, version uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slot, _, ok := s.slot(uuid, host, version); ok {
		delete(s.onlineSlots[uuid], slot)
		delete(s.slotLastActive[uuid], slot)
	}
}

// keepOnline 供已建立的连接复查名额：refresh 为 true 时按上行续期（ensureOnline），否则只核查（verifyOnline）。
// 因在线数量超限复查不通过时记一条警告；授权失效另由同步与鉴权流程处理，不在此记录。调用方随即断开连接。
func (s *TuicService) keepOnline(refresh bool, uuid, host string, uid int, version uint64) bool {
	var online bool
	if refresh {
		online = s.ensureOnline(uuid, host, version)
	} else {
		online = s.verifyOnline(uuid, host, version)
	}
	if online {
		return true
	}
	s.mu.RLock()
	_, _, authorized := s.slot(uuid, host, version)
	s.mu.RUnlock()
	if authorized {
		limiter.WarnLimited(s.logger.WithFields(log.Fields{"uid": uid, "remote": host}),
			fmt.Sprintf("%s|%d|%s", s.tag, uid, host), "TUIC user exceeded device limit, closing established connection")
	}
	return false
}

// verifyOnline 下行方向（远端→客户端）的周期性复查：只核查不续期。
func (s *TuicService) verifyOnline(uuid, host string, version ...uint64) bool {
	s.mu.RLock()

	slot, user, ok := s.slot(uuid, host, version...)
	localAllowed := limiter.VerifyDeviceSlot(s.tag, s.slotLastActive[uuid], slot, user.UID, user.DeviceLimit, user.OverLimitGrace)
	s.mu.RUnlock()
	if !ok {
		return false
	}
	if s.globalChecker.Enforcing() {
		allowed := s.globalChecker.Verify(user.UID, slot, user.DeviceLimit, limiter.UserInfo{Scope: s.tag, KickVersion: user.KickVersion, ValidUntil: user.ValidUntil, OverLimitGrace: user.OverLimitGrace}, func() (int, bool) {
			return s.currentDeviceLimit(uuid, host, user.KickVersion)
		})
		if !allowed || s.globalChecker.Enforcing() {
			return allowed
		}
	}
	return localAllowed
}

func (s *TuicService) collectUsage() []api.OnlineUser {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 先按活跃时间清理过期名额，再收集在线用户。
	// 整表清空会导致每个上报周期设备名额被重新抢占，使设备限制形同虚设；
	// 活跃连接会通过流量事件持续刷新 slotLastActive，从而稳定持有名额。
	// 账本清空也不删引用：同账号设备共用这一份，删掉后重连会各建新账本、绕过账号级上限。
	now := time.Now()
	for uuid, activeMap := range s.slotLastActive {
		for slot, last := range activeMap {
			if now.Sub(last) > limiter.OnlineSlotExpiry {
				delete(activeMap, slot)
				if slotSet, ok := s.onlineSlots[uuid]; ok {
					delete(slotSet, slot)
				}
			}
		}
	}

	var online []api.OnlineUser
	// 同账号的官方设备共用一份账本，多个认证键指向同一张表，按「账号+名额标识」去重
	seen := make(map[string]struct{})
	for uuid, slotSet := range s.onlineSlots {
		user, ok := s.users[uuid]
		if !ok {
			continue
		}
		for slot := range slotSet {
			key := strconv.Itoa(user.UID) + "|" + slot
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			online = append(online, limiter.OnlineUsers(user.UID, slot)...)
		}
	}

	return append(online, limiter.OverLimitOnlineUsers(s.tag)...)
}

func (s *TuicService) userMonitor() error {
	if time.Since(s.startAt) < time.Duration(s.config.UpdatePeriodic)*time.Second {
		return nil
	}

	if !s.config.DisableUploadTraffic {
		defer func() {
			if err := s.apiClient.ReportUserTraffic(); err != nil {
				s.logger.Error(err)
			}
		}()
	}

	CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
	if err != nil {
		s.logger.Error(err)
	} else {
		if err = s.apiClient.ReportNodeStatus(&api.NodeStatus{CPU: CPU, Mem: Mem, Disk: Disk, Uptime: Uptime}); err != nil {
			s.logger.Error(err)
		}
	}

	newUserInfo, err := s.apiClient.GetUserList()
	if err != nil {
		s.logger.Error(err)
		// Track consecutive API failures for recovery
		if api.IsAPIFailure(err) {
			failures := s.consecutiveFailures.Add(1)
			s.logger.Warnf("API communication failure detected (%d/%d)", failures, api.MaxConsecutiveFailures)
			if failures >= api.MaxConsecutiveFailures {
				s.logger.Errorf("Consecutive API failures reached threshold (%d), triggering service recovery...", failures)
				s.triggerRecovery()
			}
		}
		return nil
	}
	s.consecutiveFailures.Store(0)
	s.syncUsers(newUserInfo)
	if s.hasUnbuiltAuthUser() && !s.awaitingRebuild() {
		if err := s.updateInboundUsers(); err != nil {
			s.logger.Errorf("TUIC user update failed: %v", err)
		}
	}

	// Check Rule
	if !s.config.DisableGetRule && s.rules != nil {
		if ruleList, err := s.apiClient.GetNodeRule(); err != nil {
			s.logger.Errorf("Get rule list filed: %s", err)
		} else {
			// 面板删光规则时返回空列表，也要落地，否则旧规则会一直拦到节点重启
			if err := s.rules.UpdateRule(s.tag, *ruleList); err != nil {
				s.logger.Error(err)
			}
		}
		// Update exempt users
		if exemptUsers, err := s.apiClient.GetExemptUsers(); err != nil {
			s.logger.Errorf("Get exempt users failed: %s", err)
		} else {
			s.rules.UpdateExemptUsers(s.tag, exemptUsers)
		}
	}

	onlineUsers := s.collectUsage()
	if err = s.apiClient.ReportNodeOnlineUsers(&onlineUsers); err != nil {
		s.logger.Error(err)
	}
	if kicks := limiter.TakeDeviceKicks(s.tag); len(kicks) > 0 {
		if err = s.apiClient.ReportKickedUsers(&kicks); err != nil {
			s.logger.Error(err)
		}
	}

	// Report Illegal user
	if s.rules != nil {
		if detectResult, err := s.rules.GetDetectResult(s.tag); err != nil {
			s.logger.Error(err)
		} else if len(*detectResult) > 0 {
			if err = s.apiClient.ReportIllegal(detectResult); err != nil {
				s.logger.Error(err)
			} else {
				s.logger.Printf("Report %d illegal behaviors", len(*detectResult))
			}
		}
	}

	return nil
}

// nodeMonitor watches for TUIC node configuration changes from the panel
// (port, TLS/SNI, TUIC-specific options, etc.) and hot-reloads the sing-box
// instance when a change is detected.
func (s *TuicService) nodeMonitor() error {
	if time.Since(s.startAt) < time.Duration(s.config.UpdatePeriodic)*time.Second {
		return nil
	}

	nodeInfo, err := s.apiClient.GetNodeInfo()
	if err != nil {
		s.logger.Error(err)
		// Track consecutive API failures for recovery
		if api.IsAPIFailure(err) {
			failures := s.consecutiveFailures.Add(1)
			s.logger.Warnf("API communication failure detected (%d/%d)", failures, api.MaxConsecutiveFailures)

			// Check if we should trigger auto-recovery
			if failures >= api.MaxConsecutiveFailures {
				s.logger.Errorf("Consecutive API failures reached threshold (%d), triggering service recovery...", failures)
				s.triggerRecovery()
			}
		}
		return nil
	}

	s.consecutiveFailures.Store(0)

	if nodeInfo == nil || nodeInfo.NodeType != "Tuic" {
		if s.logger != nil {
			if nodeInfo == nil {
				s.logger.Warnf("TUIC node monitor: unexpected node info: nil")
			} else {
				s.logger.Warnf("TUIC node monitor: unexpected node info: type=%s id=%d port=%d", nodeInfo.NodeType, nodeInfo.NodeID, nodeInfo.Port)
			}
		}
		return nil
	}

	// Some panels update node-related metadata frequently without changing the
	// actual TUIC configuration, which may cause the ETag to change on every
	// poll. Guard against unnecessary hot-reloads by comparing the new NodeInfo
	// with the current in-memory value, similar to controller.nodeInfoMonitor.
	if current := s.currentNodeInfo(); current != nil && !s.needsRebuild() && reflect.DeepEqual(current, nodeInfo) {
		return nil
	}

	if err := s.reloadNode(nodeInfo); err != nil {
		s.logger.Errorf("TUIC node reload failed: %v", err)
	}

	return nil
}

func determineRate(nodeLimit, userLimit uint64) (limit uint64) {
	if nodeLimit == 0 || userLimit == 0 {
		if nodeLimit > userLimit {
			return nodeLimit
		} else if nodeLimit < userLimit {
			return userLimit
		}
		return 0
	}

	if nodeLimit > userLimit {
		return userLimit
	} else if nodeLimit < userLimit {
		return nodeLimit
	}
	return nodeLimit
}
