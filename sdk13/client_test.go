package sdk13

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReject13(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer s.Close()
	for _, origin := range []string{s.URL, "http://example.invalid"} {
		if _, e := (Client{Origin: origin}).Account(context.Background(), strings.Repeat("a", 45), 1); e == nil {
			t.Fatal("invalid proof accepted")
		}
	}
}
