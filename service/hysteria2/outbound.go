package hysteria2

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/apernet/hysteria/core/v2/server"

	"github.com/ECYCloud/ECYCloudNode/common/netguard"
)

// publicOutbound replaces hysteria's default outbound, which dials any address the
// client names, with one that keeps users off the node's loopback and private networks.
type publicOutbound struct {
	svc *Hysteria2Service
}

var errAuditBlocked = errors.New("blocked by audit rule")

var publicDialer = net.Dialer{Timeout: 10 * time.Second}

func (publicOutbound) TCP(_ *server.RequestInfo, reqAddr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(reqAddr)
	if err != nil {
		return nil, err
	}
	addrs, err := netguard.PublicAddrs(context.Background(), host)
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		var conn net.Conn
		if conn, err = publicDialer.Dial("tcp", net.JoinHostPort(addr.String(), port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// UDP 拒绝首个目标即命中审计规则的会话，只关这一个会话。
func (o publicOutbound) UDP(info *server.RequestInfo, reqAddr string) (server.UDPConn, error) {
	if err := o.CheckUDP(info, reqAddr); err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return &publicUDPConn{conn}, nil
}

// CheckUDP 审计全锥 UDP 会话的每个目标。结果按会话缓存，私网拦截因此放在 WriteTo 逐包做。
func (o publicOutbound) CheckUDP(info *server.RequestInfo, reqAddr string) error {
	if (&hyEventLogger{svc: o.svc}).auditRequest(info.AuthID, reqAddr) {
		return errAuditBlocked
	}
	return nil
}

type publicUDPConn struct {
	*net.UDPConn
}

func (c *publicUDPConn) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := c.UDPConn.ReadFrom(b)
	if addr == nil {
		return n, "", err
	}
	return n, addr.String(), err
}

func (c *publicUDPConn) WriteTo(b []byte, addr string) (int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0, err
	}
	addrs, err := netguard.PublicAddrs(context.Background(), host)
	if err != nil {
		return 0, err
	}
	return c.UDPConn.WriteToUDPAddrPort(b, netip.AddrPortFrom(addrs[0], uint16(portNumber)))
}
