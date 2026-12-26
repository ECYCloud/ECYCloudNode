package panel

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// flattenOutboundSettings 把 settings 里的 servers / vnext 嵌套写法展开成内核接受的平铺写法。
// 嵌套写法只允许一个服务器、最多一个用户；同时写了 address 时以平铺字段为准。
func flattenOutboundSettings(config *conf.OutboundDetourConfig) error {
	if config.Settings == nil {
		return nil
	}
	var key string
	switch strings.ToLower(config.Protocol) {
	case "http", "socks", "shadowsocks", "trojan":
		key = "servers"
	case "vless", "vmess":
		key = "vnext"
	default:
		return nil
	}
	var settings map[string]json.RawMessage
	if err := json.Unmarshal(*config.Settings, &settings); err != nil {
		return err
	}
	nested, ok := settings[key]
	if !ok {
		return nil
	}
	delete(settings, key)
	if _, flat := settings["address"]; !flat {
		var servers []map[string]json.RawMessage
		if err := json.Unmarshal(nested, &servers); err != nil {
			return fmt.Errorf("%q: %w", key, err)
		}
		if len(servers) != 1 {
			return fmt.Errorf("%q must have exactly one member, got %d", key, len(servers))
		}
		var users []map[string]json.RawMessage
		if raw, ok := servers[0]["users"]; ok {
			if err := json.Unmarshal(raw, &users); err != nil {
				return fmt.Errorf("%q users: %w", key, err)
			}
			if len(users) > 1 {
				return fmt.Errorf("%q users must have at most one member, got %d", key, len(users))
			}
			delete(servers[0], "users")
		}
		for _, fields := range append(servers, users...) {
			for name, value := range fields {
				settings[name] = value
			}
		}
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	*config.Settings = data
	return nil
}
