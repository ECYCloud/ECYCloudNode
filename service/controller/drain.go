package controller

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"net"
	"slices"
	"sync"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

// 面板改节点参数会移除并重建入站和出站，而内核移除时会断开其上的全部连接。
// 本文件让已建立的连接在旧入站和旧出站上用完；失去授权的连接仍由限速器断开。
// gRPC 与 mKCP 的连接和监听是一体的，移除入站时随监听一起断开。
func init() {
	for name, secure := range map[string]func(net.Listener, *gotls.Config) net.Listener{
		"raw": func(listener net.Listener, config *gotls.Config) net.Listener {
			return &rawTLSListener{listener, config}
		},
		"websocket":   gotls.NewListener,
		"httpupgrade": gotls.NewListener,
		"xhttp":       gotls.NewListener,
		"grpc":        gotls.NewListener,
	} {
		wrapListen(name, func(listen internet.ListenFunc) internet.ListenFunc {
			return listenOwned(listen, secure, name != "grpc")
		})
	}
	wrapListen("mkcp", listenPacketTLS)
}

// wrapListen 在内核没有该传输时直接终止启动：名称对不上时包装不会生效，且没有其它迹象。
func wrapListen(name string, wrap func(internet.ListenFunc) internet.ListenFunc) {
	transport, ok := internet.Transports[name]
	if !ok {
		panic("unknown Xray transport: " + name)
	}
	transport.Listen = wrap(transport.Listen)
	internet.Transports[name] = transport
}

// listenPacketTLS 与 listenOwned 一样由节点端终止 TLS。mKCP 没有可包装的监听，改在交出连接时套上。
func listenPacketTLS(listen internet.ListenFunc) internet.ListenFunc {
	return func(ctx context.Context, address xnet.Address, port xnet.Port, settings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
		config := tls.ConfigFromStreamSettings(settings)
		if config == nil {
			return listen(ctx, address, port, settings, handler)
		}
		owned := *settings
		owned.SecurityType, owned.SecuritySettings = "", nil
		serverTLS := newServerTLS(config)
		return listen(ctx, address, port, &owned, func(ctx context.Context, conn stat.Connection) {
			handler(ctx, tls.Server(conn, serverTLS))
		})
	}
}

// listenOwned 让入站 TLS 由节点端终止（证书见 newServerTLS），内核只收到握手层之上的连接，连接类型与内核自行终止时相同。
// draining 为真时监听关闭只释放端口：连接的上下文不随入站取消，传输层自己的 Close 也不被调用。
func listenOwned(listen internet.ListenFunc, secure func(net.Listener, *gotls.Config) net.Listener, draining bool) internet.ListenFunc {
	return func(ctx context.Context, address xnet.Address, port xnet.Port, settings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
		if settings.FinalMask.HasMasks() {
			return listen(ctx, address, port, settings, handler)
		}
		owned := *settings
		socket := &socketCapture{}
		// 只剩 h3 的 XHTTP 走 QUIC，证书须留给内核
		if config := tls.ConfigFromStreamSettings(settings); config != nil && !slices.Equal(config.NextProtocol, []string{"h3"}) {
			serverTLS := newServerTLS(config)
			if settings.ProtocolName == "grpc" {
				serverTLS.NextProtos = []string{"h2"}
			}
			socket.secure = func(listener net.Listener) net.Listener { return secure(listener, serverTLS) }
			owned.SecurityType, owned.SecuritySettings = "", nil
		}
		owned.FinalMask = internet.NewFinalMask([]internet.TCPMask{socket}, nil, settings.SocketSettings)
		if draining {
			ctx = context.WithoutCancel(ctx)
		}
		listener, err := listen(ctx, address, port, &owned, handler)
		if err != nil {
			return nil, err
		}
		if socket.Listener == nil {
			if socket.secure != nil {
				// TLS 没有套上，不能以明文对外监听
				_ = listener.Close()
				return nil, errors.New("TLS was not applied to the " + settings.ProtocolName + " listener")
			}
			return listener, nil
		}
		if !draining {
			return listener, nil
		}
		return socket, nil
	}
}

// rawTLSListener 返回内核的 TLS 连接类型，XTLS Vision 与回落按它识别 TLS 连接。
type rawTLSListener struct {
	net.Listener
	config *gotls.Config
}

func (l *rawTLSListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return tls.Server(conn, l.config), nil
}

// socketCapture 借内核的监听包装接口取得端口套接字，并在 secure 非空时套上 TLS。
type socketCapture struct {
	net.Listener
	secure func(net.Listener) net.Listener
}

func (s *socketCapture) Listen(listener net.Listener) (net.Listener, error) {
	s.Listener = listener
	if s.secure != nil {
		return s.secure(listener), nil
	}
	return listener, nil
}

func (*socketCapture) WrapConnClient(_ context.Context, conn net.Conn, _ *xnet.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	return conn, nil
}

func (*socketCapture) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return conn, nil
}

func addInboundHandler(server *core.Instance, config *core.InboundHandlerConfig) error {
	// 用户的上下文派生自这里：删除用户仍会断开该用户的连接，移除入站不会
	create := func(ctx context.Context, settings *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
		return core.NewInboundProxy(context.WithoutCancel(ctx), settings)
	}
	handler, err := inbound.NewHandler(server.Ctx, config, server.Policy, server.Stats, server.Dispatcher, create)
	if err != nil {
		return err
	}
	return server.Inbound.AddHandler(server.Ctx, handler)
}

// drainingOutbound 被移除后等最后一条连接结束才关闭。
type drainingOutbound struct {
	outbound.Handler
	mu     sync.Mutex
	active int
	closed bool
}

func (o *drainingOutbound) Dispatch(ctx context.Context, link *buf.Link) {
	o.mu.Lock()
	o.active++
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		o.active--
		last := o.closed && o.active == 0
		o.mu.Unlock()
		if last {
			_ = o.Handler.Close()
		}
	}()
	o.Handler.Dispatch(ctx, link)
}

func (o *drainingOutbound) Close() error {
	o.mu.Lock()
	o.closed = true
	idle := o.active == 0
	o.mu.Unlock()
	if idle {
		return o.Handler.Close()
	}
	return nil
}
