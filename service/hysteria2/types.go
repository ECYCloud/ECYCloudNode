package hysteria2

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/ECYCloud/ECYCloudNode/api"
	"github.com/ECYCloud/ECYCloudNode/common/limiter"
	"github.com/ECYCloud/ECYCloudNode/common/rule"
	"github.com/ECYCloud/ECYCloudNode/common/task"
	"github.com/ECYCloud/ECYCloudNode/service/controller"
)

type Hysteria2Service struct {
	apiClient api.API
	config    *controller.Config

	clientInfo api.ClientInfo
	nodeInfo   *api.NodeInfo

	server server.Server

	tag     string
	startAt time.Time
	tasks   []periodicTask
	logger  *log.Entry

	rules *rule.Manager

	// globalChecker 跨节点全局设备限制（共享 Redis），未启用时为 nil
	globalChecker *limiter.GlobalDeviceChecker

	mu             sync.RWMutex
	users          map[string]userRecord           // uuid -> user
	overLimit      map[string]bool                 // uuid -> over device limit
	onlineSlots    map[string]map[string]struct{}  // uuid -> set of slots
	slotLastActive map[string]map[string]time.Time // uuid -> slot -> last active time
	blockedIDs     map[string]bool                 // connection id -> blocked by audit
	connections    map[string]map[string]struct{}  // uuid -> authenticated connection ids
	udpSessions    map[string]map[uint32]struct{}  // connection id -> open UDP session ids
	streams        sync.Map                        // server.HyStream -> *server.StreamStats, for the sniff hook and audit
	rateLimiters   map[string]*rate.Limiter        // uuid -> per-user speed limiter
	// rebuildPending 记录「server 尚未按 nodeInfo 装好」。面板随后会返回 304，
	// 届时既没有新配置可比，DeepEqual 也判不出重建没走完。
	rebuildPending bool
	// rebuildRetryAt / rebuildBackoff 给重试加退避。证书缺失时构建会真的向 ACME
	// 发起签发，每个巡检周期重试一次会撞签发方的失败限额。
	rebuildRetryAt time.Time
	rebuildBackoff time.Duration

	// reloadMu serializes hot-reload operations (node / cert changes) so that
	// we never rebuild the underlying Hysteria2 server concurrently from
	// multiple goroutines (nodeMonitor, certMonitor, Start).
	reloadMu    sync.Mutex
	lifecycleMu sync.RWMutex
	closed      bool
	generation  uint64

	// portHopRules keeps track of the iptables rules we added for Hysteria2
	// port hopping so that we can reliably remove or update them when the
	// panel configuration changes or the service stops.
	portHopRules []portHopRule

	// Recovery tracking for IP whitelist / connectivity issues
	// consecutiveFailures 由用户与节点两个周期任务各自的 goroutine 同时累加、清零
	consecutiveFailures atomic.Int32
	recoveryMutex       sync.Mutex
	recoveryInProgress  bool
}

type userRecord struct {
	TrafficIdentity string
	ValidUntil      int64
	KickVersion     uint64
	ClientID        int
	UID             int
	DeviceLimit     int
	OverLimitGrace  int64
	SpeedLimit      uint64
}

// portHopRule describes a single iptables REDIRECT rule for a contiguous
// destination port range. FromPortStart and FromPortEnd are inclusive. ToPort
// is the underlying Hysteria2 server port (offset_port_node) to which traffic
// is redirected.
type portHopRule struct {
	FromPortStart uint16
	FromPortEnd   uint16
	ToPort        uint16
}

type periodicTask struct {
	tag string
	*task.Periodic
}
