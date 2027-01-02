package admission

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestIndependentStreamAndOrdinaryBudget(t *testing.T) {
	regularEntered := make(chan struct{}, 2)
	streamEntered := make(chan struct{}, 1)
	release := make(chan struct{})
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		default:
		}
		if r.URL.Path == "/events" {
			streamEntered <- struct{}{}
		} else {
			regularEntered <- struct{}{}
		}
		<-release
		w.WriteHeader(204)
	})
	h := Wrap(next, Limits{2, 16, 10}, "/events", Limits{1, 4, 4})
	done := make(chan int, 3)
	call := func(path string, spawn bool, spoof string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Forwarded-For", spoof)
		w := httptest.NewRecorder()
		if spawn {
			go func() { h.ServeHTTP(w, r); done <- w.Code }()
			return 0
		}
		h.ServeHTTP(w, r)
		return w.Code
	}
	call("/events", true, "192.0.2.1")
	<-streamEntered
	if call("/events", false, "198.51.100.2") != 429 {
		t.Fatal("stream exceeded cap")
	}
	call("/proof", true, "192.0.2.1")
	<-regularEntered
	call("/proof", true, "192.0.2.2")
	<-regularEntered
	if call("/proof", false, "198.51.100.3") != 429 {
		t.Fatal("ordinary exceeded cap")
	}
	close(release)
	for i := 0; i < 3; i++ {
		if <-done != 204 {
			t.Fatal("admitted request failed")
		}
	}
}
func TestRateBudgetAndRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	var hits atomic.Int32
	h := wrapClock(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }),
		Limits{1, 3, 2}, "", Limits{}, func() time.Time { return now })
	call := func(i int) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/proof", nil)
		r.RemoteAddr = "192.0.2.9:" + string(rune('0'+i))
		r.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for i := 0; i < 3; i++ {
		if call(i).Code != 204 {
			t.Fatal("initial burst rejected")
		}
	}
	w := call(4)
	if w.Code != 429 || w.Header().Get("Retry-After") != "1" || w.Header().Get("Cache-Control") != "no-store" || hits.Load() != 3 {
		t.Fatal("budget bypass or malformed retry response")
	}
	now = now.Add(-time.Second)
	if call(5).Code != 429 {
		t.Fatal("clock rollback increased budget")
	}
	now = time.Unix(1000, 0).Add(500 * time.Millisecond)
	if call(6).Code != 204 || call(7).Code != 429 {
		t.Fatal("refill pace wrong")
	}
	now = now.Add(time.Hour)
	for i := 0; i < 3; i++ {
		if call(i).Code != 204 {
			t.Fatal("burst did not recover")
		}
	}
	if call(4).Code != 429 {
		t.Fatal("unbounded recovery burst")
	}
}
func TestSlotReleasedOnPanic(t *testing.T) {
	h := Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic("test-only panic")
		}
		w.WriteHeader(204)
	}), Limits{1, 5, 1}, "", Limits{})
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic")
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/panic", nil))
	}()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/proof", nil))
	if w.Code != 204 {
		t.Fatal("slot leaked")
	}
}

// Real HTTP sockets use only local loopback. Header timeout releases a slow
// connection, and a subsequent request is admitted. No external target.
func TestLoopbackSlowHeaderAndShutdown(t *testing.T) {
	start, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := start.Addr().String()
	start.Close()
	s := &http.Server{Addr: addr, ReadHeaderTimeout: 150 * time.Millisecond, ReadTimeout: time.Second, WriteTimeout: time.Second, IdleTimeout: 50 * time.Millisecond,
		Handler: Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }), Limits{1, 8, 8}, "", Limits{})}
	done := make(chan error, 1)
	go func() { done <- ListenAndServe(s, 1) }()
	var c net.Conn
	for i := 0; i < 100; i++ {
		c, e = net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if e == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	defer s.Close()
	if _, e = c.Write([]byte("GET / HTTP/1.1\r\n")); e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	res, e := client.Get("http://" + addr + "/")
	if e != nil {
		t.Fatal("slow socket did not release", e)
	}
	body, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(body) != "ok" {
		t.Fatal("ordinary request failed", e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-done:
		if e != http.ErrServerClosed {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not shut down")
	}
}
