//go:build !linux

package agent

import (
	"context"
	"errors"
)

func (h *Holder) listen(context.Context) error { return errors.New("nfqueue needs Linux") }
