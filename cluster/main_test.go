package main

import (
	"bytes"
	"testing"
)

func TestFragments(t *testing.T) {
	for n := 1; n < 257; n++ {
		b := make([]byte, n)
		for k := range b {
			b[k] = byte(k)
		}
		for i := range 3 {
			p := split(b)
			p[i][0] ^= 1
			z, e := recoverData(p, sum(b))
			if e != nil || !bytes.Equal(b, z) {
				t.Fatal(i, n)
			}
			p[i] = nil
			_, e = recoverData(p, sum(b))
			if e != nil {
				t.Fatal(e)
			}
			p[(i+1)%3] = nil
			if _, e = recoverData(p, sum(b)); e == nil {
				t.Fatal("single part accepted")
			}
		}
	}
}
