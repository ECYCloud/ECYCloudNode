package tuic

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/ECYCloud/ECYCloudNode/common/mylego"
	"github.com/ECYCloud/ECYCloudNode/common/netguard"
	"github.com/ECYCloud/ECYCloudNode/common/rule"
)

func (s *TuicService) buildSingBox() (*box.Box, string, error) {
	listenIP := s.config.ListenIP
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	addr, err := netip.ParseAddr(listenIP)
	if err != nil {
		return nil, "", fmt.Errorf("invalid ListenIP %s: %w", listenIP, err)
	}
	port := s.nodeInfo.Port
	if port == 0 || port > 65535 {
		return nil, "", fmt.Errorf("invalid port %d", port)
	}

	certFile, keyFile, err := getOrIssueCert(s.config.CertConfig)
	if err != nil {
		return nil, "", err
	}

	ctx := context.Background()
	registry := include.InboundRegistry()
	inbound.Register[option.TUICInboundOptions](registry, "tuic", s.newDeviceInbound)
	ctx = box.Context(ctx, registry, include.OutboundRegistry(), include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())

	opts := option.Options{
		Log: &option.LogOptions{
			Level:     "warn",
			Timestamp: true,
		},
	}

	listen := option.ListenOptions{
		Listen:     (*badoption.Addr)(&addr),
		ListenPort: uint16(port),
	}

	tlsOpt := &option.InboundTLSOptions{
		Enabled:         true,
		CertificatePath: certFile,
		KeyPath:         keyFile,
	}

	// Set ALPN for TUIC (only if configured, no hardcoded default)
	if len(s.nodeInfo.TuicConfig.ALPN) > 0 {
		tlsOpt.ALPN = s.nodeInfo.TuicConfig.ALPN
	}

	s.mu.Lock()
	users := make([]option.TUICUser, len(s.authUsers))
	copy(users, s.authUsers)
	s.mu.Unlock()

	if len(users) == 0 {
		return nil, "", fmt.Errorf("no users available for TUIC authentication")
	}

	// Log user count for debugging
	s.logger.Infof("Building TUIC inbound with %d users", len(users))

	// Parse congestion control (only if configured, no hardcoded default)
	congestionControl := s.nodeInfo.TuicConfig.CongestionControl

	// Parse heartbeat duration
	heartbeat := time.Duration(s.nodeInfo.TuicConfig.Heartbeat) * time.Second
	if heartbeat == 0 {
		heartbeat = 10 * time.Second
	}

	// Auth timeout (default 10 seconds for better network tolerance)
	authTimeout := 10 * time.Second

	inOpts := &option.TUICInboundOptions{
		ListenOptions:     listen,
		Users:             users,
		CongestionControl: congestionControl,
		AuthTimeout:       badoption.Duration(authTimeout),
		ZeroRTTHandshake:  s.nodeInfo.TuicConfig.ZeroRTTHandshake,
		Heartbeat:         badoption.Duration(heartbeat),
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: tlsOpt,
		},
		// 内核默认每条连接可开 1<<60 条并发双向流，未认证的连接在认证超时内就能大量开流占用内存；
		// 1024 与 Hysteria2 内核的默认值一致。认证前的单向流上限写死在内核里，这里改不到
		QUICOptions: option.QUICOptions{HTTP2Options: option.HTTP2Options{MaxConcurrentStreams: 1024}},
	}

	opts.Inbounds = []option.Inbound{
		{
			Type:    "tuic",
			Tag:     s.inboundTag,
			Options: inOpts,
		},
	}
	opts.Outbounds = []option.Outbound{
		{
			Type:    "direct",
			Tag:     "direct",
			Options: &option.DirectOutboundOptions{},
		},
	}
	rules := netguard.SingBoxRules()
	if !s.config.DisableSniffing {
		rules = append([]option.Rule{rule.SingBoxSniffRule()}, rules...)
	}
	opts.Route = &option.RouteOptions{Rules: rules}

	boxInstance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return nil, "", err
	}

	tracker := &tuicTracker{svc: s}
	boxInstance.Router().AppendTracker(tracker)

	s.recordBuiltUsers(users)

	return boxInstance, s.inboundTag, nil
}

func getOrIssueCert(certConfig *mylego.CertConfig) (string, string, error) {
	if certConfig == nil {
		return "", "", fmt.Errorf("CertConfig is nil")
	}
	switch certConfig.CertMode {
	case "file":
		if certConfig.CertFile == "" || certConfig.KeyFile == "" {
			return "", "", fmt.Errorf("cert file path or key file path not exist")
		}
		return certConfig.CertFile, certConfig.KeyFile, nil
	case "dns":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		return lego.DNSCert()
	case "http", "tls":
		lego, err := mylego.New(certConfig)
		if err != nil {
			return "", "", err
		}
		return lego.HTTPCert()
	default:
		return "", "", fmt.Errorf("unsupported certmode: %s", certConfig.CertMode)
	}
}

// certMonitor checks and renews the TUIC certificate when needed. When a
// renewal actually happens (ok == true), the TUIC sing-box instance is
// hot-reloaded so the new certificate is picked up without restarting the
// whole ECYCloudNode process.
func (s *TuicService) certMonitor() error {
	if s.config == nil || s.config.CertConfig == nil {
		return nil
	}

	current := s.currentNodeInfo()
	if current == nil || !current.EnableTLS {
		return nil
	}

	switch s.config.CertConfig.CertMode {
	case "dns", "http", "tls":
		lego, err := mylego.New(s.config.CertConfig)
		if err != nil {
			s.logger.Error(err)
			return nil
		}
		certPath, keyPath, ok, err := lego.RenewCert()
		if err != nil {
			s.logger.Error(err)
			return nil
		}
		if ok {
			s.logger.Infof("TUIC certificate renewed for %s, reloading node (cert=%s, key=%s)", s.config.CertConfig.CertDomain, certPath, keyPath)
			if err := s.reloadNode(current); err != nil {
				s.logger.Errorf("TUIC certificate reload failed: %v", err)
			}
		}
	}

	return nil
}
