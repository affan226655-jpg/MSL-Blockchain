// Package guard shares only public checkpoint status with the submit gateway.
package guard

import (
	"encoding/hex"
	"time"
)

type Lease struct {
	Network, Pin, Root         string
	Height, Checked, BlockTime int64
	Open                       bool
}

func (l Lease) Valid(network, pin string, now int64) bool {
	_, e := hex.DecodeString(l.Root)
	return l.Open && l.Network == network && l.Pin == pin && l.Height > 0 && len(l.Root) == 64 && e == nil &&
		l.Checked > 0 && l.Checked <= now && now-l.Checked < 15 && l.BlockTime > 0 && l.BlockTime <= l.Checked+5 && now-l.BlockTime < 90
}
func (l Lease) Current(network, pin string) bool { return l.Valid(network, pin, time.Now().Unix()) }
