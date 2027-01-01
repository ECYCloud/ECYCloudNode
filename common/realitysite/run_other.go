//go:build !linux

package realitysite

import (
	"context"
	"errors"
)

const (
	filesUID = -1
	filesGID = -1
)

func runFiles(context.Context) error { return errors.ErrUnsupported }
