package panel

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"dario.cat/mergo"
	"github.com/r3labs/diff/v3"
	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/ECYCloud/ECYCloudNode/api"
	"github.com/ECYCloud/ECYCloudNode/api/sspanel"
	"github.com/ECYCloud/ECYCloudNode/app/mydispatcher"
	_ "github.com/ECYCloud/ECYCloudNode/cmd/distro/all"
	"github.com/ECYCloud/ECYCloudNode/common/limiter"
	"github.com/ECYCloud/ECYCloudNode/common/mylego"
	"github.com/ECYCloud/ECYCloudNode/common/unlockcheck"
	"github.com/ECYCloud/ECYCloudNode/service"
	"github.com/ECYCloud/ECYCloudNode/service/anytls"
	"github.com/ECYCloud/ECYCloudNode/service/controller"
	"github.com/ECYCloud/ECYCloudNode/service/hysteria2"
	"github.com/ECYCloud/ECYCloudNode/service/tuic"
)

// Panel Structure
type Panel struct {
	access      sync.Mutex
	panelConfig *Config
	Server      *core.Instance
	Service     []service.Service
	Running     bool
	retryStop   chan struct{}
	retryDone   chan struct{}
}

var nodeRetryMin, nodeRetryMax = 30 * time.Second, 5 * time.Minute

func New(panelConfig *Config) *Panel {
	p := &Panel{panelConfig: panelConfig}
	return p
}

// expandNodesConfig 将单条 Nodes 配置中声明的多个 NodeID 表达式展开为多个逻辑节点。
// 这样用户可以在同一份 ApiConfig/ControllerConfig 下，通过 NodeID: "41,42,43"
// 一次性启动多个面板节点，避免复制大段重复配置。
//
// 注意：该函数是 *纯函数*，不会修改传入的 nodes 切片本身，而是返回一份新的
// 展开结果。这样可以避免在多次热重载或重复调用 Start 时，对底层配置结构体
// 进行不可预期的原地修改。
func expandNodesConfig(nodes []*NodesConfig) []*NodesConfig {
	if len(nodes) == 0 {
		return nodes
	}

	expanded := make([]*NodesConfig, 0, len(nodes))
	for _, nodeConfig := range nodes {
		// 保持对空指针的兼容处理
		if nodeConfig == nil || nodeConfig.ApiConfig == nil {
			expanded = append(expanded, nodeConfig)
			continue
		}

		apiCfg := nodeConfig.ApiConfig

		// 从 NodeID 表达式中解析出所有有效的节点 ID：
		//   NodeID: 41
		//   NodeID: "41,42,43"
		//
		// 对于值为 "0" 的情况（面板端按 IP 自动匹配节点），不做展开，保持原始配置。
		ids := parseNodeIDExpr(apiCfg.NodeID)

		// 如果最终没有合法的 NodeID，则保持原行为，后续逻辑会按之前的方式报错/处理。
		// 包括：
		//   - NodeID 为空字符串；
		//   - NodeID 为 "0"（自动按 IP 匹配节点）；
		//   - NodeID 中所有条目都无法解析为合法整数。
		if len(ids) == 0 {
			expanded = append(expanded, nodeConfig)
			continue
		}

		// 为每一个 NodeID 复制一份节点配置，共享 ControllerConfig
		for _, id := range ids {
			ncCopy := *nodeConfig             // 结构体浅拷贝
			apiCopy := *apiCfg                // ApiConfig 浅拷贝
			apiCopy.NodeID = strconv.Itoa(id) // 为该实例设置独立的 NodeID 字符串
			ncCopy.ApiConfig = &apiCopy
			expanded = append(expanded, &ncCopy)
		}
	}

	return expanded
}

// parseNodeIDExpr 解析 NodeID 字段中的表达式，返回去重后的正整数 ID 列表。
//
// 支持以下形式：
//
//	NodeID: 41
//	NodeID: "41,42,43"
//
// 返回值仅包含 > 0 的整数；解析失败或为空时返回 nil。
// 特殊地，当 NodeID 为 "0" 时，视为按 IP 自动匹配节点的旧行为，本函数也返回 nil，
// 以便上层逻辑保持原始配置而不做展开。
func parseNodeIDExpr(expr string) []int {
	expr = strings.TrimSpace(expr)
	if expr == "" || expr == "0" {
		return nil
	}

	parts := strings.Split(expr, ",")
	ids := make([]int, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.Atoi(part)
		if err != nil || id <= 0 {
			continue
		}
		// 去重
		exists := false
		for _, existing := range ids {
			if existing == id {
				exists = true
				break
			}
		}
		if !exists {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return ids
}

func (p *Panel) loadCore(panelConfig *Config) (*core.Instance, error) {
	// Log Config
	coreLogConfig := &conf.LogConfig{}
	logConfig := getDefaultLogConfig()
	if panelConfig.LogConfig != nil {
		if _, err := diff.Merge(logConfig, panelConfig.LogConfig, logConfig); err != nil {
			log.Panicf("Read Log config failed: %s", err)
		}
	}
	coreLogConfig.LogLevel = logConfig.Level
	coreLogConfig.AccessLog = logConfig.AccessPath
	// 没有指定访问日志文件时，内核的访问记录与节点自身日志一样只在 info / debug 输出
	if level := strings.ToLower(logConfig.Level); logConfig.AccessPath == "" && level != "info" && level != "debug" {
		coreLogConfig.AccessLog = "none"
	}
	coreLogConfig.ErrorLog = logConfig.ErrorPath

	// DNS config
	// DNS 文件读不到或格式错时退回默认 DNS，可选配置出错不能让节点起不来
	coreDnsConfig := &conf.DNSConfig{}
	if panelConfig.DnsConfigPath != "" {
		data, err := os.ReadFile(panelConfig.DnsConfigPath)
		if err == nil {
			err = json.Unmarshal(data, coreDnsConfig)
		}
		if err != nil {
			log.Errorf("Failed to load DNS config %s, using the default DNS: %s", panelConfig.DnsConfigPath, err)
			coreDnsConfig = &conf.DNSConfig{}
		}
	}

	// init controller's DNS config
	// for _, config := range p.panelConfig.NodesConfig {
	// 	config.ControllerConfig.DNSConfig = coreDnsConfig
	// }

	dnsConfig, err := coreDnsConfig.Build()
	if err != nil {
		log.Errorf("Failed to understand DNS config, using the default DNS. Please check: https://xtls.github.io/config/dns.html for help: %s", err)
		dnsConfig, _ = (&conf.DNSConfig{}).Build()
	}

	// Routing config
	coreRouterConfig := &conf.RouterConfig{}
	if panelConfig.RouteConfigPath != "" {
		if data, err := os.ReadFile(panelConfig.RouteConfigPath); err != nil {
			return nil, fmt.Errorf("failed to read Routing config file at: %s", panelConfig.RouteConfigPath)
		} else {
			if err = json.Unmarshal(data, coreRouterConfig); err != nil {
				return nil, fmt.Errorf("failed to unmarshal Routing config: %s", panelConfig.RouteConfigPath)
			}
		}
	}
	routeConfig, err := coreRouterConfig.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to understand Routing config  Please check: https://xtls.github.io/config/routing.html for help: %s", err)
	}
	// Custom Inbound config
	var coreCustomInboundConfig []conf.InboundDetourConfig
	if panelConfig.InboundConfigPath != "" {
		if data, err := os.ReadFile(panelConfig.InboundConfigPath); err != nil {
			return nil, fmt.Errorf("failed to read Custom Inbound config file at: %s", panelConfig.InboundConfigPath)
		} else {
			if err = json.Unmarshal(data, &coreCustomInboundConfig); err != nil {
				return nil, fmt.Errorf("failed to unmarshal Custom Inbound config: %s", panelConfig.InboundConfigPath)
			}
		}
	}
	var inBoundConfig []*core.InboundHandlerConfig
	for _, config := range coreCustomInboundConfig {
		oc, err := config.Build()
		if err != nil {
			return nil, fmt.Errorf("failed to understand Inbound config, Please check: https://xtls.github.io/config/inbound.html for help: %s", err)
		}
		inBoundConfig = append(inBoundConfig, oc)
	}
	// Custom Outbound config
	var coreCustomOutboundConfig []conf.OutboundDetourConfig
	if panelConfig.OutboundConfigPath != "" {
		if data, err := os.ReadFile(panelConfig.OutboundConfigPath); err != nil {
			return nil, fmt.Errorf("failed to read Custom Outbound config file at: %s", panelConfig.OutboundConfigPath)
		} else {
			if err = json.Unmarshal(data, &coreCustomOutboundConfig); err != nil {
				return nil, fmt.Errorf("failed to unmarshal Custom Outbound config: %s", panelConfig.OutboundConfigPath)
			}
		}
	}
	var outBoundConfig []*core.OutboundHandlerConfig
	for _, config := range coreCustomOutboundConfig {
		oc, err := config.Build()
		if err != nil {
			return nil, fmt.Errorf("failed to understand Outbound config, Please check: https://xtls.github.io/config/outbound.html for help: %s", err)
		}
		outBoundConfig = append(outBoundConfig, oc)
	}
	// Policy config
	levelPolicyConfig := parseConnectionConfig(panelConfig.ConnectionConfig)
	corePolicyConfig := &conf.PolicyConfig{}
	corePolicyConfig.Levels = map[uint32]*conf.Policy{0: levelPolicyConfig}
	policyConfig, _ := corePolicyConfig.Build()
	// Build Core Config
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(coreLogConfig.Build()),
			// IMPORTANT: Register the official dispatcher FIRST so that upstream
			// code (e.g., mux.Server, vless inbound) that expects *dispatcher.DefaultDispatcher
			// receives the correct type. Our custom mydispatcher is registered
			// separately and accessed via mydispatcher.Type() in controller.go.
			// The dataPathWrapper.Dispatch method handles VLESS same-node routing.
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&mydispatcher.Config{}),
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(policyConfig),
			serial.ToTypedMessage(dnsConfig),
			serial.ToTypedMessage(routeConfig),
		},
		Inbound: inBoundConfig,
	}
	server, err := core.New(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create instance: %s", err)
	}
	if err := controller.AddCustomOutbounds(server, outBoundConfig); err != nil {
		server.Close()
		return nil, fmt.Errorf("failed to add custom outbound: %s", err)
	}

	return server, nil
}

// CheckConfig 用新配置试建一次内核（不启动、不监听），热重载据此决定是否替换正在运行的实例。
func CheckConfig(panelConfig *Config) error {
	server, err := (&Panel{}).loadCore(panelConfig)
	if err != nil {
		return err
	}
	return server.Close()
}

// Start the panel
func (p *Panel) Start() {
	p.access.Lock()
	defer p.access.Unlock()

	// 先记录一次从配置文件反序列化得到的原始节点列表，方便排查热重载
	// 时 Nodes 为空或结构异常的问题。
	rawNodes := p.panelConfig.NodesConfig
	log.Printf("Start the panel.. (raw nodes = %d)", len(rawNodes))
	for i, n := range rawNodes {
		if n == nil || n.ApiConfig == nil {
			log.Printf("  raw node[%d]: <nil>", i)
			continue
		}
		log.Printf("  raw node[%d]: ApiHost=%s, NodeID=%q", i, n.ApiConfig.APIHost, n.ApiConfig.NodeID)
	}

	// 在启动之前先展开可能包含多个 NodeID 的节点配置；为了避免修改原始配置，
	// 这里在本地生成一份展开后的节点列表。
	nodes := expandNodesConfig(rawNodes)
	log.Printf("Start the panel.. (logical nodes = %d)", len(nodes))

	// 预先注册所有节点 ID 用于媒体检测共享
	// 这必须在任何节点启动之前完成，确保第一个执行检测的节点能为所有节点上报结果
	unlockcheck.ResetNodeIDs()
	registered := 0
	for _, nodeConfig := range nodes {
		if nodeConfig == nil || nodeConfig.ApiConfig == nil {
			continue
		}
		nodeIDStr := strings.TrimSpace(nodeConfig.ApiConfig.NodeID)
		if nodeIDStr == "" || nodeIDStr == "0" {
			continue
		}
		if nodeID, err := strconv.Atoi(nodeIDStr); err == nil && nodeID > 0 {
			unlockcheck.RegisterNodeID(nodeConfig.ApiConfig.APIHost, nodeID)
			registered++
		}
	}
	log.Printf("[UnlockCheck] Pre-registered all %d node IDs for shared detection", registered)

	// Load Core
	server, err := p.loadCore(p.panelConfig)
	if err != nil {
		log.Panic(err)
	}
	if err := server.Start(); err != nil {
		log.Panicf("Failed to start instance: %s", err)
	}
	p.Server = server

	// Load Nodes config
	var failed []*NodesConfig
	for _, nodeConfig := range nodes {
		if svc := p.newNodeService(server, nodeConfig); svc != nil && startService(svc) {
			p.Service = append(p.Service, svc)
		} else {
			failed = append(failed, nodeConfig)
		}
	}

	if len(p.Service) == 0 {
		log.Warn("No services started for any node; please check your Nodes config and panel connectivity")
	}
	if len(failed) > 0 {
		p.retryStop = make(chan struct{})
		p.retryDone = make(chan struct{})
		go p.retryNodes(failed, func(nodeConfig *NodesConfig) service.Service { return p.newNodeService(server, nodeConfig) }, p.retryStop, p.retryDone)
	}
	p.Running = true
	return
}

// startService 不因单个节点启动失败而 panic，以免影响其它节点；失败时先关闭以释放已占用的端口与账本。
func startService(svc service.Service) bool {
	if err := svc.Start(); err != nil {
		log.Errorf("Panel Start failed for a service: %s", err)
		if err := svc.Close(); err != nil {
			log.Errorf("Panel Close failed for a service: %s", err)
		}
		return false
	}
	return true
}

// retryNodes 在后台重试启动失败的节点（面板暂时不可达、证书未就绪等），恢复后无需重启进程。
func (p *Panel) retryNodes(nodes []*NodesConfig, build func(*NodesConfig) service.Service, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	delay := nodeRetryMin
	for len(nodes) > 0 {
		select {
		case <-stop:
			return
		case <-time.After(delay):
		}
		var still []*NodesConfig
		for _, nodeConfig := range nodes {
			svc := build(nodeConfig)
			if svc == nil || !startService(svc) {
				still = append(still, nodeConfig)
				continue
			}
			p.access.Lock()
			select {
			case <-stop:
				p.access.Unlock()
				if err := svc.Close(); err != nil {
					log.Errorf("Panel Close failed for a service: %s", err)
				}
				return
			default:
			}
			p.Service = append(p.Service, svc)
			p.access.Unlock()
		}
		nodes = still
		delay = min(delay*2, nodeRetryMax)
	}
}

// newNodeService 拉取节点信息并按节点类型创建服务；节点信息拉取失败时返回 nil。
func (p *Panel) newNodeService(server *core.Instance, nodeConfig *NodesConfig) service.Service {
	apiClient := sspanel.New(nodeConfig.ApiConfig)
	if webAPI, err := apiClient.GetWebAPIConfig(); err != nil {
		log.Warnf("Failed to get webapi config from panel: %v", err)
	} else if webAPI != nil && nodeConfig.ApiConfig != nil {
		newHost := strings.TrimSpace(webAPI.APIHost)
		oldHost := strings.TrimSpace(nodeConfig.ApiConfig.APIHost)
		if newHost != "" && strings.TrimRight(newHost, "/") != strings.TrimRight(oldHost, "/") {
			if err := sspanel.CheckAPIHost(oldHost, newHost); err != nil {
				log.Warnf("Ignoring panel-provided ApiHost %q for node %d: %v", newHost, apiClient.NodeID, err)
			} else if err := apiClient.UpdateAPIHost(newHost); err != nil {
				log.Warnf("Cannot retain traffic state for node %d after panel address change, keep using ApiHost %q: %v", apiClient.NodeID, oldHost, err)
			} else {
				log.Infof("ApiHost updated from panel: %s -> %s", oldHost, newHost)
				nodeConfig.ApiConfig.APIHost = newHost
				// 共享检测按面板地址分组，换地址后要按新地址登记，否则本节点收不到结果
				unlockcheck.RegisterNodeID(newHost, apiClient.NodeID)
			}
		}
	}

	// Register service for this node
	controllerConfig := getDefaultControllerConfig()
	if nodeConfig.ControllerConfig != nil {
		if err := mergo.Merge(controllerConfig, nodeConfig.ControllerConfig, mergo.WithOverride); err != nil {
			log.Panicf("Read Controller Config Failed")
		}
	}
	// 证书相关配置改为完全由面板下发和自动推导，不再支持通过
	// config.yml 的 ControllerConfig.CertConfig 手动填写。为避免旧
	// 配置产生干扰，这里直接丢弃来自本地配置文件的 CertConfig。
	controllerConfig.CertConfig = nil

	var svc service.Service

	// If the panel exposes global ECYCloudNode cert settings, merge Provider/Email/
	// DNSEnv into the controller's CertConfig. When CertConfig is missing
	// from config.yml (which is common now that certificate settings are
	// managed from the panel), allocate a minimal struct on demand and
	// default CertMode to "dns" so that TLS nodes work out-of-the-box.
	panelCert, certErr := apiClient.GetECYCloudNodeCertConfig()
	if certErr != nil {
		log.Warnf("Failed to get ECYCloudNode cert config from panel: %v", certErr)
	} else if panelCert != nil {
		if controllerConfig.CertConfig == nil {
			controllerConfig.CertConfig = &mylego.CertConfig{}
		}
		// panel 仅下发 Provider/Email/DNSEnv，不关心 CertMode，若此时
		// 仍为空则默认使用 DNS-01 ACME（"dns"），避免后续出现
		// "unsupported certmode: " 之类错误。
		if controllerConfig.CertConfig.CertMode == "" {
			controllerConfig.CertConfig.CertMode = "dns"
		}
		if panelCert.Provider != "" {
			controllerConfig.CertConfig.Provider = panelCert.Provider
		}
		if panelCert.Email != "" {
			controllerConfig.CertConfig.Email = panelCert.Email
		}
		if len(panelCert.DNSEnv) > 0 {
			if controllerConfig.CertConfig.DNSEnv == nil {
				controllerConfig.CertConfig.DNSEnv = make(map[string]string)
			}
			for k, v := range panelCert.DNSEnv {
				controllerConfig.CertConfig.DNSEnv[k] = v
			}
		}
	}

	// 全局设备限制的 Redis 连接信息由面板下发（设置中心-节点相关：
	// 站点IP、RedisPassword、TLS 与 CA）。config.yml 中 RedisAddr/RedisPassword
	// 留空时自动读取面板值；本地填写值优先，便于特殊网络拓扑覆盖。
	if glc := controllerConfig.GlobalDeviceLimitConfig; glc != nil && glc.Enable && (glc.RedisAddr == "" || glc.RedisPassword == "") {
		panelGlobal, err := apiClient.GetGlobalLimitConfig()
		if err != nil {
			// 启动后不再重拉，交给 retryNodes 稍后整节点重试，避免整个生命周期缺少 Redis 配置
			log.Errorf("Failed to get global limit config from panel, retry this node later: %v", err)
			return nil
		} else if panelGlobal != nil {
			applyPanelRedis(glc, panelGlobal)
		}
		if glc.RedisAddr == "" {
			log.Warn("GlobalDeviceLimitConfig enabled but RedisAddr is empty (config.yml 未填且面板“站点IP”为空), global device limit will not work")
		}
	}

	nodeInfo, err := apiClient.GetNodeInfo()
	if err != nil {
		// 对于单个节点的拉取失败，不再直接 panic 终止整个进程，而是
		// 打印错误并跳过该节点，保证其它已正确配置的节点仍然可以正常
		// 启动和提供服务。
		apiCfg := nodeConfig.ApiConfig
		log.Errorf("Get node info failed, skip this node (ApiHost=%s, NodeID=%s): %v",
			func() string {
				if apiCfg != nil {
					return apiCfg.APIHost
				}
				return ""
			}(),
			func() string {
				if apiCfg != nil {
					return apiCfg.NodeID
				}
				return ""
			}(),
			err,
		)
		return nil
	}

	// 证书配置启动后不再重拉，TLS 节点缺它时交给 retryNodes 稍后整节点重试
	if certErr != nil && nodeInfo.EnableTLS && !nodeInfo.EnableREALITY {
		log.Errorf("ECYCloudNode cert config unavailable for TLS node %d, retry this node later", apiClient.NodeID)
		return nil
	}

	// Derive per-node certificate configuration from panel SNI / Host
	// when TLS is enabled and REALITY is not in use. This allows using
	// different certificates per node without duplicating config.yml.
	if nodeInfo != nil && nodeInfo.EnableTLS && !nodeInfo.EnableREALITY {
		// When CertConfig is missing, create one; if CertMode is still
		// empty at this point, default it to dns so that DNS-01 ACME is
		// used by default for TLS nodes.
		if controllerConfig.CertConfig == nil {
			controllerConfig.CertConfig = &mylego.CertConfig{}
		}
		if controllerConfig.CertConfig.CertMode == "" {
			controllerConfig.CertConfig.CertMode = "dns"
		}

		sni := nodeInfo.SNI
		if sni == "" {
			// Fallback to Host when SNI is not explicitly provided
			sni = nodeInfo.Host
		}
		if sni != "" {
			baseCert := *controllerConfig.CertConfig // copy value
			nodeCert := &baseCert

			switch nodeCert.CertMode {
			case "file":
				// When CertFile/KeyFile are not explicitly configured, use a
				// simple convention based on SNI under /etc/ECYCloudNode/cert.
				if nodeCert.CertFile == "" && nodeCert.KeyFile == "" {
					nodeCert.CertDomain = sni
					nodeCert.CertFile = "/etc/ECYCloudNode/cert/" + sni + ".cert"
					nodeCert.KeyFile = "/etc/ECYCloudNode/cert/" + sni + ".key"
				} else if nodeCert.CertDomain == "" {
					// If a static path is configured but CertDomain is empty,
					// still record the logical domain for ACME/renewal logs.
					nodeCert.CertDomain = sni
				}
			case "dns", "http", "tls":
				// For ACME modes, prefer panel SNI as CertDomain when it is
				// not explicitly specified in config.yml.
				if nodeCert.CertDomain == "" {
					nodeCert.CertDomain = sni
				}
			}

			controllerConfig.CertConfig = nodeCert
		}
	}

	if nodeInfo != nil {
		switch nodeInfo.NodeType {
		case "Hysteria2":
			// For Hysteria2 we don't use xray-core controller, instead we
			// start a dedicated Hysteria2 service.
			serviceConfig := *controllerConfig // shallow copy
			serviceConfig.CertConfig = controllerConfig.CertConfig
			svc = hysteria2.New(apiClient, &serviceConfig)
		case "AnyTLS":
			// AnyTLS uses a sing-box based independent service.
			serviceConfig := *controllerConfig // shallow copy
			serviceConfig.CertConfig = controllerConfig.CertConfig
			svc = anytls.New(apiClient, &serviceConfig)
		case "Tuic":
			// TUIC uses a sing-box based independent service.
			serviceConfig := *controllerConfig // shallow copy
			serviceConfig.CertConfig = controllerConfig.CertConfig
			svc = tuic.New(apiClient, &serviceConfig)
		}
	}

	if svc == nil {
		// Default behaviour: use the original controller service.
		svc = controller.New(server, apiClient, controllerConfig)
	}

	return svc
}

// Close the panel
func (p *Panel) Close() {
	p.access.Lock()
	stop, done := p.retryStop, p.retryDone
	p.retryStop, p.retryDone = nil, nil
	p.access.Unlock()
	// 先等重试协程退出：它登记服务时要拿 access，且仍在使用即将关闭的内核实例
	if stop != nil {
		close(stop)
		<-done
	}
	p.access.Lock()
	defer p.access.Unlock()
	for _, s := range p.Service {
		// 单个 service 关闭失败不能中断后续关闭：否则 xray core 与其子
		// goroutine 会被留下，热重载时新旧实例还会抢同一个端口。
		if err := s.Close(); err != nil {
			log.Errorf("Panel Close failed for a service: %s", err)
		}
	}
	p.Service = nil
	// Start() 在 loadCore 失败时会 panic，此时 cmd 的 defer p.Close() 仍会执行，
	// Server 尚未赋值。
	if p.Server != nil {
		p.Server.Close()
		p.Server = nil
	}
	p.Running = false
	return
}

func parseConnectionConfig(c *ConnectionConfig) (policy *conf.Policy) {
	connectionConfig := getDefaultConnectionConfig()
	if c != nil {
		if _, err := diff.Merge(connectionConfig, c, connectionConfig); err != nil {
			log.Panicf("Read ConnectionConfig failed: %s", err)
		}
	}
	policy = &conf.Policy{
		StatsUserUplink:   true,
		StatsUserDownlink: true,
		Handshake:         &connectionConfig.Handshake,
		ConnectionIdle:    &connectionConfig.ConnIdle,
		UplinkOnly:        &connectionConfig.UplinkOnly,
		DownlinkOnly:      &connectionConfig.DownlinkOnly,
		BufferSize:        &connectionConfig.BufferSize,
	}

	return
}

// applyPanelRedis 按面板下发值补齐 config.yml 未填的 Redis 连接信息。
// TLS 与 CA 只随面板地址一起生效：本地另填 RedisAddr 时指向的是别的 Redis，不能套用面板的 TLS 设置。
func applyPanelRedis(glc *limiter.GlobalDeviceLimitConfig, panelGlobal *api.GlobalLimitConfig) {
	if glc.RedisAddr == "" && panelGlobal.SiteIP != "" {
		glc.RedisAddr = panelGlobal.SiteIP + ":6379"
		glc.RedisTLS = glc.RedisTLS || panelGlobal.RedisTLS
		if glc.RedisCAFile == "" {
			glc.RedisCA = panelGlobal.RedisCA
		}
	}
	if glc.RedisPassword == "" && panelGlobal.RedisPassword != "" {
		glc.RedisPassword = panelGlobal.RedisPassword
	}
}
