package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const (
	// MaxConsecutiveFailures 是触发服务自动重启的连续 API 失败阈值。
	// 当 monitor 连续检测到 API 通讯失败达到此次数后，服务会自动执行
	// Close + Start 重启循环，以便在面板更新白名单后自动恢复通讯。
	MaxConsecutiveFailures = 3
)

// IsAPIFailure 判断 API 调用返回的错误是否代表与面板的通讯失败。
func IsAPIFailure(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "ret") && strings.Contains(lower, "invalid") {
		return true
	}
	if strings.Contains(lower, "failed") {
		return true
	}
	return false
}

// Config API config
type Config struct {
	TrafficDir string `mapstructure:"TrafficDir"`
	APIHost    string `mapstructure:"ApiHost"`
	// NodeID 支持单个或多个节点 ID：
	//   NodeID: 41
	//   NodeID: "41,42,43"
	//
	// 当 NodeID 为空字符串时，视为未配置；
	// 当仅为数字时表示单个节点；当包含逗号时会在 Panel.expandNodesConfig
	// 中被拆分为多个逻辑节点，每个逻辑节点拥有独立的 NodeID。
	NodeID       string  `mapstructure:"NodeID"`
	Key          string  `mapstructure:"ApiKey"`
	Timeout      int     `mapstructure:"Timeout"`
	SpeedLimit   float64 `mapstructure:"SpeedLimit"`
	DeviceLimit  int     `mapstructure:"DeviceLimit"`
	RuleListPath string  `mapstructure:"RuleListPath"`
}

// NodeStatus Node status
type NodeStatus struct {
	CPU    float64
	Mem    float64
	Disk   float64
	Uptime uint64
}

type NodeInfo struct {
	AcceptProxyProtocol  bool
	TrustedXForwardedFor []string
	NodeType             string // Must be Vmess, VLESS, Trojan, Shadowsocks, Hysteria2, AnyTLS, Tuic
	NodeID               int
	Port                 uint32
	SpeedLimit           uint64 // Bps
	TransportProtocol    string
	Host                 string
	Path                 string
	// SNI is derived from the panel's sni, server_name, or host.
	SNI             string
	EnableTLS       bool
	VlessFlow       string
	VlessDecryption string
	CypherMethod    string
	ServerKey       string
	ServiceName     string
	Header          json.RawMessage
	Seed            string
	EnableREALITY   bool
	REALITYConfig   *REALITYConfig
	Hysteria2Config *Hysteria2Config
	AnyTLSConfig    *AnyTLSConfig
	TuicConfig      *TuicConfig
}

// ECYCloudNodeCertConfig describes the certificate-related configuration
// that ECYCloudNode can load from the panel (e.g. Cloudflare DNS provider
// and its environment variables for lego/ACME).
type ECYCloudNodeCertConfig struct {
	Provider string `json:"provider"`
	Email    string `json:"email"`
	DNSEnv   DNSEnv `json:"dns_env"`
}

// DNSEnv 面板没有配置 DNS 变量时 PHP 把空数组输出成 []，按空表接收，否则整份证书配置都会被丢弃
type DNSEnv map[string]string

func (e *DNSEnv) UnmarshalJSON(data []byte) error {
	if strings.TrimSpace(string(data)) == "[]" {
		*e = nil
		return nil
	}
	var values map[string]string
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	*e = values
	return nil
}

// GlobalLimitConfig describes the panel-managed Redis connection info
// (设置中心-节点相关) used by the cross-node global device limit.
type GlobalLimitConfig struct {
	SiteIP        string `json:"site_ip"`
	RedisPassword string `json:"redis_password"`
	RedisTLS      bool   `json:"redis_tls"`
	RedisCA       string `json:"redis_ca"` // PEM; empty: system roots
}

// WebAPIConfig is the panel-managed API host (设置中心「订阅域名」subUrl).
type WebAPIConfig struct {
	APIHost string `json:"api_host"`
}

type Hysteria2Config struct {
	Obfs                  string
	ObfsPassword          string
	UpMbps                int
	DownMbps              int
	IgnoreClientBandwidth bool

	// Port hopping configuration for Hysteria2. These fields are populated
	// from the panel custom_config when the node type is Hysteria2.
	//
	// PortHopPorts is a canonical, comma-separated expression such as
	// "30000-50000,60000" mirroring the panel-side representation.
	PortHopEnabled bool
	PortHopPorts   string
}

type AnyTLSConfig struct {
	PaddingScheme []string
}

type TuicConfig struct {
	CongestionControl string
	UDPRelayMode      string
	ZeroRTTHandshake  bool
	Heartbeat         int
	ALPN              []string
}

type UserInfo struct {
	TrafficIdentity string
	ValidUntil      int64
	KickVersion     uint64
	UID             int
	ClientID        int
	UUID            string
	Passwd          string
	Port            uint32
	Method          string
	SpeedLimit      uint64 // Bps
	DeviceLimit     int
	OverLimitGrace  int64 // 第三方 IP 超出在线上限后放行的秒数，0 为立即拒绝
}

// keySecret 每次启动随机生成：键会作为 Xray 的 email 进访问日志，带密钥的摘要无法从日志离线比对出连接密码；
// 键只在进程内使用，不落盘、不进 Redis，重启后变化不影响任何状态。
var keySecret = func() []byte {
	secret := make([]byte, 32)
	rand.Read(secret)
	return secret
}()

// Key 带凭据摘要：面板重置 UUID / 密码后键随之改变，旧凭据建立的连接与 mux 子流
// 在限速器里查不到授权而被断开；UID 必须留在最后一段，审计按它解析用户。
func (u UserInfo) Key(tag string) string {
	if u.TrafficIdentity != "" {
		tag += "|" + u.TrafficIdentity
	}
	if u.ClientID != 0 {
		tag += fmt.Sprintf("|client-%d", u.ClientID)
	}
	mac := hmac.New(sha256.New, keySecret)
	mac.Write([]byte(u.UUID + "\x00" + u.Passwd + "\x00" + u.Method))
	return fmt.Sprintf("%s|%s|%d", tag, hex.EncodeToString(mac.Sum(nil)[:8]), u.UID)
}

type OnlineUser struct {
	UID      int
	IP       string
	ClientID int
}

type ClientInfo struct {
	APIHost string
	NodeID  int
	// QUICResetKey 是 QUIC 无状态重置密钥，由节点凭据派生，重建监听或重启进程后保持不变，
	// 旧连接的客户端才能立刻得知连接已失效，否则要等空闲超时。
	QUICResetKey [32]byte
}

type DetectRule struct {
	ID      int
	Pattern *regexp.Regexp
}

type DetectResult struct {
	UID    int
	RuleID int
	IP     string
}

// ExemptUser represents a user's audit exemption configuration.
// Rules dimension: GlobalExempt=true means exempt from all rules; otherwise ExemptRuleIDs lists allowed rule IDs.
// Nodes dimension: GlobalNode=true means exempt on all nodes; otherwise ExemptNodeIDs lists nodes where the exemption applies.
type ExemptUser struct {
	UID           int
	GlobalExempt  bool  // true = exempt from all rules
	ExemptRuleIDs []int // non-nil only when GlobalExempt is false
	GlobalNode    bool  // true = exemption applies on all nodes
	ExemptNodeIDs []int // non-nil only when GlobalNode is false
}

type REALITYConfig struct {
	Dest             string
	ProxyProtocolVer uint64
	ServerNames      []string
	PrivateKey       string
	MinClientVer     string
	MaxClientVer     string
	MaxTimeDiff      uint64
	ShortIds         []string
	Mldsa65Seed      string
	// SelfSite makes the node host a local website for ServerNames[0] and use it instead of Dest
	SelfSite bool
}

// UnlockCheckConfig represents the streaming unlock check configuration
// retrieved from the panel.
type UnlockCheckConfig struct {
	// Enabled indicates whether unlock check is enabled
	Enabled bool `json:"enabled"`
	// CheckInterval is the interval between checks in hours
	CheckInterval int `json:"check_interval"`
}
