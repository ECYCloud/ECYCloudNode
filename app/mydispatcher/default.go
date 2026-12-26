// Package mydispatcher 提供各节点共用的限速、审计与流量记录组件。
package mydispatcher

import (
	"github.com/ECYCloud/ECYCloudNode/common/limiter"
	"github.com/ECYCloud/ECYCloudNode/common/rule"
)

// DefaultDispatcher 只承载同一内核实例上各节点共用的限速器与审计规则，由 Panel 创建后传给各 controller；
// 转发由内核的官方 dispatcher 完成，审计、名额、限速与计费都在 controller 的出站包装里执行。
type DefaultDispatcher struct {
	Limiter     *limiter.Limiter
	RuleManager *rule.Manager
}

func New() *DefaultDispatcher {
	return &DefaultDispatcher{Limiter: limiter.New(), RuleManager: rule.New()}
}
