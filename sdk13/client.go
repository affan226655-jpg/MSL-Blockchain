// Package sdk13 reads MSL wallet proofs using caller-supplied trust anchors.
package sdk13

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"msl.local/executor/light6"
	"net"
	"net/http"
	"net/url"
	"time"
)

type Client struct{ Origin, Network, ValidatorPin string }

func (c Client) Account(ctx context.Context, address string, minHeight int64) (json.RawMessage, error) {
	u, e := url.Parse(c.Origin)
	bad := errors.New("invalid proof request or response")
	if e != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || !(u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) || minHeight < 1 || len(address) != 45 {
		return nil, bad
	}
	req, e := http.NewRequestWithContext(ctx, "GET", c.Origin+"/v6/proof?id="+url.QueryEscape(address), nil)
	if e != nil {
		return nil, e
	}
	h := http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return bad }}
	res, e := h.Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, bad
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 4194305))
	var p light6.Proof
	if e != nil || len(b) > 4194304 || json.Unmarshal(b, &p) != nil {
		return nil, bad
	}
	return p.Verify(c.Network, c.ValidatorPin, address, minHeight, time.Now())
}
