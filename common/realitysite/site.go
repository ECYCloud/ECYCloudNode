// Package realitysite hosts a local website that lets REALITY use the node's own domain as its disguise.
//
// The site listens only on the loopback address. REALITY forwards unauthenticated visits here, TLS uses a real
// certificate for the domain, and the file storage app serves the pages.
package realitysite

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	stdlog "log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/ECYCloud/ECYCloudNode/common/mylego"
)

const (
	certCheckInterval = 12 * time.Hour
	// The retry delay doubles from 15 minutes: Let's Encrypt allows 5 failures per domain per hour
	certRetryMin = 15 * time.Minute
	certRetryMax = 6 * time.Hour
)

// certMu serializes issuance: mylego passes DNS credentials through process environment variables, and all domains share the account files
var certMu sync.Mutex

// languageFile matches the language files of the page. The page follows the browser language and falls back to English
// when a language file is missing, so these files are hidden
var languageFile = regexp.MustCompile(`^/public/static/assets/[a-z]{2}(-[a-z]{2})?-[\w-]{8}\.js$`)

// Site is the website of one domain
type Site struct {
	domain string
	addr   string
	server *http.Server
	cert   atomic.Pointer[tls.Certificate]
	cancel context.CancelFunc
}

// Start begins listening and returns immediately. The certificate is issued and renewed in the background; until then
// the site uses the certificate on disk or a self-signed one.
// REALITY users do not verify this certificate, so a failed issuance affects only the disguise, not the users.
func Start(domain string, certConfig func() (*mylego.CertConfig, error), logger *log.Entry) (*Site, error) {
	placeholder, err := selfSigned(domain)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Site{domain: domain, addr: listener.Addr().String(), cancel: cancel}
	s.cert.Store(placeholder)
	if lego, err := mylego.New(&mylego.CertConfig{CertDomain: domain}); err == nil {
		if certFile, keyFile, err := lego.ExistingCert(); err == nil {
			if err := s.load(certFile, keyFile); err != nil {
				logger.Warnf("Load REALITY site certificate for %s: %v", domain, err)
			}
		}
	}

	files.acquire()
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "files"})
	proxy.Transport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
		IdleConnTimeout: time.Minute,
	}
	discard := stdlog.New(io.Discard, "", 0)
	proxy.ErrorLog = discard
	s.server = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if languageFile.MatchString(r.URL.Path) {
				r.URL.Path = "/public/static/assets/none.js"
			}
			proxy.ServeHTTP(w, r)
		}),
		ErrorLog:          discard,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.cert.Load(), nil },
		},
	}
	go func() {
		if err := s.server.ServeTLS(listener, "", ""); !errors.Is(err, http.ErrServerClosed) {
			logger.Errorf("REALITY site for %s stopped: %v", domain, err)
		}
	}()
	go s.maintainCert(ctx, certConfig, logger)
	return s, nil
}

// Domain returns the domain of the site
func (s *Site) Domain() string { return s.domain }

// Addr returns the local address to use as the REALITY dest
func (s *Site) Addr() string { return s.addr }

// Close stops the site. An issuance in progress finishes on its own and its result stays on disk for the next start
func (s *Site) Close() {
	s.cancel()
	_ = s.server.Close()
	files.release()
}

func (s *Site) maintainCert(ctx context.Context, certConfig func() (*mylego.CertConfig, error), logger *log.Entry) {
	retry := certRetryMin
	for {
		wait := certCheckInterval
		if err := s.refreshCert(certConfig); err != nil {
			logger.Errorf("REALITY site certificate for %s is not ready, users are not affected, retry in %s: %v", s.domain, retry, err)
			wait = retry
			retry = min(2*retry, certRetryMax)
		} else {
			retry = certRetryMin
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *Site) refreshCert(certConfig func() (*mylego.CertConfig, error)) error {
	certMu.Lock()
	defer certMu.Unlock()
	config, err := certConfig()
	if err != nil {
		return err
	}
	config.CertDomain = s.domain
	lego, err := mylego.New(config)
	if err != nil {
		return err
	}
	certFile, keyFile, err := lego.DNSCert()
	if err != nil {
		return err
	}
	if certFile == "" {
		return errors.New("certificate was not issued, check the DNS provider settings in the panel")
	}
	// Load the current certificate even if the renewal fails
	_, _, _, renewErr := lego.RenewCert()
	return errors.Join(s.load(certFile, keyFile), renewErr)
}

func (s *Site) load(certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	s.cert.Store(&cert)
	return nil
}

func selfSigned(domain string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
