package controller

import (
	"errors"

	"github.com/ECYCloud/ECYCloudNode/api"
	"github.com/ECYCloud/ECYCloudNode/common/mylego"
	"github.com/ECYCloud/ECYCloudNode/common/realitysite"
)

// withRealitySite starts or stops the local website according to the node config and returns node info whose dest points to it.
// It returns a copy and leaves nodeInfo untouched: nodeInfo is compared with the next response from the panel, and a
// modified one would look like a config change and rebuild the node over and over.
func (c *Controller) withRealitySite(nodeInfo *api.NodeInfo) (*api.NodeInfo, error) {
	reality := nodeInfo.REALITYConfig
	if !nodeInfo.EnableREALITY || reality == nil || !reality.SelfSite {
		c.closeRealitySite()
		return nodeInfo, nil
	}
	if len(reality.ServerNames) == 0 || reality.ServerNames[0] == "" {
		return nil, errors.New("REALITY uses the node domain but the panel did not provide it")
	}
	domain := reality.ServerNames[0]
	if c.realitySite == nil || c.realitySite.Domain() != domain {
		c.closeRealitySite()
		site, err := realitysite.Start(domain, c.realitySiteCertConfig, c.logger)
		if err != nil {
			return nil, err
		}
		c.realitySite = site
		c.logger.Infof("REALITY site started for %s", domain)
	}
	info, config := *nodeInfo, *reality
	config.Dest = c.realitySite.Addr()
	config.ProxyProtocolVer = 0
	info.REALITYConfig = &config
	return &info, nil
}

func (c *Controller) closeRealitySite() {
	if c.realitySite != nil {
		c.realitySite.Close()
		c.realitySite = nil
	}
}

// realitySiteCertConfig is fetched before each issuance: the panel sends no DNS credentials if the node did not need a certificate at startup
func (c *Controller) realitySiteCertConfig() (*mylego.CertConfig, error) {
	cert, err := c.apiClient.GetECYCloudNodeCertConfig()
	if err != nil {
		return nil, err
	}
	if cert == nil || cert.Provider == "" {
		return nil, errors.New("the panel has no DNS provider configured for certificates")
	}
	return &mylego.CertConfig{CertMode: "dns", Provider: cert.Provider, Email: cert.Email, DNSEnv: cert.DNSEnv}, nil
}
