package controller

import (
	"bytes"
	gotls "crypto/tls"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/common/ocsp"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

const (
	certCheckInterval = time.Minute
	ocspInterval      = time.Hour
)

type getCertificateFunc func(*gotls.ClientHelloInfo) (*gotls.Certificate, error)

// serverCerts 为入站 TLS 提供证书：握手时按间隔检查证书文件，内容变化后新握手使用新证书，已建立的连接不受影响。
// 读取失败或证书与私钥不匹配（续期写到一半）时沿用当前证书，下次检查重试。
type serverCerts struct {
	mu        sync.Mutex // 保护 config
	stapling  sync.Mutex // 让 OCSP 查询逐个进行，后开始的查询总是最后写入
	config    *tls.Config
	nextCheck atomic.Int64
	nextOCSP  atomic.Int64
	current   atomic.Pointer[getCertificateFunc]
	staples   atomic.Pointer[map[string][]byte] // 叶证书 DER => OCSP 响应
}

// newServerTLS 的其余 TLS 参数与按域名选证书的规则都由内核的 GetTLSConfig 生成。
func newServerTLS(config *tls.Config) *gotls.Config {
	s := &serverCerts{config: proto.Clone(config).(*tls.Config)}
	for _, entry := range s.config.Certificate {
		// 自定义入站可声明证书只加载一次，内核对这类证书既不重载也不装订 OCSP
		if entry.OneTimeLoading {
			entry.CertificatePath, entry.OcspStapling = "", 0
		}
		// 内核不再为这些证书启动自己的重载任务
		entry.OneTimeLoading = true
	}
	server := s.build()
	s.nextCheck.Store(time.Now().Add(certCheckInterval).UnixNano())
	s.nextOCSP.Store(time.Now().Add(ocspInterval).UnixNano())
	go s.refreshStaples()
	server.GetCertificate = s.getCertificate
	return server
}

func (s *serverCerts) build() *gotls.Config {
	server := s.config.GetTLSConfig()
	get := getCertificateFunc(server.GetCertificate)
	s.current.Store(&get)
	return server
}

func (s *serverCerts) getCertificate(hello *gotls.ClientHelloInfo) (*gotls.Certificate, error) {
	if due(&s.nextCheck, certCheckInterval) && s.reload() {
		s.nextOCSP.Store(0)
	}
	if due(&s.nextOCSP, ocspInterval) {
		go s.refreshStaples()
	}
	cert, err := (*s.current.Load())(hello)
	if err != nil || cert == nil {
		return cert, err
	}
	if staples := s.staples.Load(); staples != nil && (*staples)[string(cert.Certificate[0])] != nil {
		stapled := *cert
		stapled.OCSPStaple = (*staples)[string(cert.Certificate[0])]
		return &stapled, nil
	}
	return cert, nil
}

// due 在到期时只对一个调用者返回 true，并排定下一次。
func due(next *atomic.Int64, interval time.Duration) bool {
	now := time.Now()
	at := next.Load()
	return at <= now.UnixNano() && next.CompareAndSwap(at, now.Add(interval).UnixNano())
}

func (s *serverCerts) reload() (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.config.Certificate {
		if entry.CertificatePath == "" || entry.KeyPath == "" {
			continue
		}
		cert, err := filesystem.ReadCert(entry.CertificatePath)
		if err == nil {
			var key []byte
			if key, err = filesystem.ReadCert(entry.KeyPath); err == nil {
				if bytes.Equal(cert, entry.Certificate) && bytes.Equal(key, entry.Key) {
					continue
				}
				if _, err = gotls.X509KeyPair(cert, key); err == nil {
					entry.Certificate, entry.Key, changed = cert, key, true
					log.Infof("TLS certificate %s reloaded", entry.CertificatePath)
					continue
				}
			}
		}
		log.Warnf("Keep using the current TLS certificate, reloading %s failed: %v", entry.CertificatePath, err)
	}
	if changed {
		s.build()
	}
	return changed
}

func (s *serverCerts) refreshStaples() {
	s.stapling.Lock()
	defer s.stapling.Unlock()
	s.mu.Lock()
	var pairs []gotls.Certificate
	for _, entry := range s.config.Certificate {
		if entry.OcspStapling == 0 || entry.Usage != tls.Certificate_ENCIPHERMENT {
			continue
		}
		if pair, err := gotls.X509KeyPair(entry.Certificate, entry.Key); err == nil && len(pair.Leaf.OCSPServer) > 0 {
			pairs = append(pairs, pair)
		}
	}
	s.mu.Unlock()
	staples := make(map[string][]byte, len(pairs))
	for _, pair := range pairs {
		leaf := string(pair.Certificate[0])
		staple, err := ocsp.GetOCSPForCert(pair.Certificate)
		if err != nil {
			log.Warnf("OCSP stapling for %v failed: %v", pair.Leaf.DNSNames, err)
			if old := s.staples.Load(); old != nil {
				staple = (*old)[leaf]
			}
		}
		staples[leaf] = staple
	}
	s.staples.Store(&staples)
}
