package controller

import (
	"context"
	"net"
	"sync"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

// 面板改节点参数会移除并重建入站和出站，而内核移除时会断开其上的全部连接。
// 本文件让已建立的连接在旧入站和旧出站上用完；失去授权的连接仍由限速器断开。
// gRPC 与 mKCP 的连接和监听是一体的，移除入站时随监听一起断开。
func init() {
	for _, name := range []string{"raw", "websocket", "httpupgrade", "xhttp"} {
		transport := internet.Transports[name]
		transport.Listen = listenDraining(transport.Listen)
		internet.Transports[name] = transport
	}
}

// listenDraining 让监听关闭时只释放端口：连接的上下文不随入站取消，传输层自己的 Close 也不被调用。
func listenDraining(listen internet.ListenFunc) internet.ListenFunc {
	return func(ctx context.Context, address xnet.Address, port xnet.Port, settings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
		if settings.FinalMask.HasMasks() {
			return listen(ctx, address, port, settings, handler)
		}
		socket := &socketCapture{}
		settings.FinalMask = internet.NewFinalMask([]internet.TCPMask{socket}, nil, settings.SocketSettings)
		listener, err := listen(context.WithoutCancel(ctx), address, port, settings, handler)
		if err != nil || socket.Listener == nil {
			return listener, err
		}
		return socket, nil
	}
}

// socketCapture 借内核的监听包装接口取得端口套接字，不改动连接内容。
type socketCapture struct {
	net.Listener
}

func (s *socketCapture) Listen(listener net.Listener) (net.Listener, error) {
	s.Listener = listener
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
