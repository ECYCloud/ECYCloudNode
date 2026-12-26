package anytls

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/ECYCloud/ECYCloudNode/api"
	"github.com/ECYCloud/ECYCloudNode/common/limiter"
	"github.com/ECYCloud/ECYCloudNode/common/rule"
	"github.com/ECYCloud/ECYCloudNode/common/task"
	"github.com/ECYCloud/ECYCloudNode/service/controller"
)

type AnyTLSService struct {
	apiClient api.API
	config    *controller.Config

	clientInfo api.ClientInfo
	nodeInfo   *api.NodeInfo

	box        *box.Box
	inboundTag string
	// frontListener 仅在节点开启 Proxy Protocol 时使用，见 proxyprotocol.go。
	frontListener net.Listener

	tag     string
	startAt time.Time
	tasks   []periodicTask
	logger  *log.Entry

	rules *rule.Manager

	// globalChecker 跨节点全局设备限制（共享 Redis），未启用时为 nil
	globalChecker *limiter.GlobalDeviceChecker

	mu             sync.RWMutex
	users          map[string]userRecord           // authKey -> user
	onlineSlots    map[string]map[string]struct{}  // authKey -> set of slots
	slotLastActive map[string]map[string]time.Time // authKey -> slot -> last active time
	authUsers      []option.AnyTLSUser             // users for sing-anytls authentication
	rateLimiters   map[string]*rate.Limiter        // authKey -> per-user speed limiter
	builtAuthUsers map[string]struct{}
	// rebuildPending 记录「inbound 尚未按 nodeInfo 跑起来」。面板随后会返回 304，
	// 届时既没有新配置可比，DeepEqual 也判不出重建没走完。
	rebuildPending bool
	// rebuildRetryAt / rebuildBackoff 给重试加退避。证书缺失时构建会真的向 ACME
	// 发起签发，每个巡检周期重试一次会撞签发方的失败限额。
	rebuildRetryAt time.Time
	rebuildBackoff time.Duration

	// reloadMu prevents concurrent rebuilds of the underlying sing-box
	// instance when node configuration or certificates change.
	reloadMu    sync.Mutex
	lifecycleMu sync.RWMutex
	closed      bool
	generation  uint64

	// sessions 是客户端连上来的底层连接。客户端会一直复用它们，服务停止时要一并关闭，
	// 否则后续请求都落在停用的实例上。
	sessions sync.Map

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

type periodicTask struct {
	tag string
	*task.Periodic
}
