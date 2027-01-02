// Package admission provides bounded HTTP ingress admission. It complements
// upstream TLS/proxy and per-client policies; it is not a volumetric DDoS shield.
// Budgets are per process, independent of request identity and forwarded headers.
package admission

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/netutil"
)

// Limits are constant for each service role. Connections and work are bounded
// separately: idle/slow sockets do not consume a handler slot, and HTTP
// multiplexing cannot bypass the work budget.
type Limits struct {
	Concurrent, Burst int
	PerSecond         float64
}

type lane struct {
	slots  chan struct{}
	mu     sync.Mutex
	tokens float64
	burst  float64
	rate   float64
	last   time.Time
}

func newLane(l Limits, now time.Time) *lane {
	if l.Concurrent < 1 || l.Burst < 1 || !(l.PerSecond > 0) {
		panic("invalid HTTP ingress budget")
	}
	return &lane{slots: make(chan struct{}, l.Concurrent), tokens: float64(l.Burst), burst: float64(l.Burst), rate: l.PerSecond, last: now}
}

func (l *lane) request(now time.Time) bool {
	select {
	case l.slots <- struct{}{}:
	default:
		return false
	}
	l.mu.Lock()
	if now.After(l.last) {
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}
	allowed := l.tokens >= 1
	if allowed {
		l.tokens--
	}
	l.mu.Unlock()
	if !allowed {
		l.release()
	}
	return allowed
}

func (l *lane) release() { <-l.slots }

// Wrap gives ordinary requests and an optional long-lived event path separate
// budgets. Rejected work never reaches the underlying service. There is no
// attacker-controlled map, queue, goroutine, ticker or forwarded-IP parsing.
func Wrap(next http.Handler, regular Limits, streamPath string, stream Limits) http.Handler {
	return wrapClock(next, regular, streamPath, stream, time.Now)
}

func wrapClock(next http.Handler, regular Limits, streamPath string, stream Limits, clock func() time.Time) http.Handler {
	a := newLane(regular, clock())
	var b *lane
	if streamPath != "" {
		b = newLane(stream, clock())
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := a
		if b != nil && r.Method == http.MethodGet && r.URL.Path == streamPath {
			l = b
		}
		if !l.request(clock()) {
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("{\"error\":\"request budget exceeded\"}\n"))
			return
		}
		defer l.release()
		next.ServeHTTP(w, r)
	})
}

// ListenAndServe caps accepted sockets, including idle and incomplete HTTP
// requests. Callers retain their existing read/write/header/idle timeouts.
// This does not change the service's configured bind address or upstream trust.
func ListenAndServe(srv *http.Server, maxConnections int) error {
	if srv == nil || maxConnections < 1 {
		return errors.New("invalid HTTP connection budget")
	}
	tcp, e := net.Listen("tcp", srv.Addr)
	if e != nil {
		return e
	}
	l := netutil.LimitListener(tcp, maxConnections)
	defer l.Close()
	return srv.Serve(l)
}
