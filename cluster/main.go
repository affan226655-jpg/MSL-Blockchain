package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func need(b bool) {
	if !b {
		panic("invalid argument or integrity check failed")
	}
}
func sum(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func read(p string) ([]byte, error) {
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !s.Mode().IsRegular() || s.Size() < 1 || s.Size() > 192<<20 {
		return nil, errors.New("invalid size")
	}
	return io.ReadAll(io.LimitReader(f, 192<<20))
}
func put(p string, b []byte, repair bool) error {
	if old, e := read(p); e == nil && bytes.Equal(old, b) {
		return nil
	}
	dir := filepath.Dir(p)
	f, e := os.CreateTemp(dir, ".partial-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if repair {
		e = os.Rename(f.Name(), p)
	} else {
		e = os.Link(f.Name(), p)
	}
	if e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return e
	}
	old, e := read(p)
	if e != nil {
		return e
	}
	if !bytes.Equal(old, b) {
		return errors.New("readback mismatch")
	}
	return nil
}
func xor(a, b []byte) []byte {
	c := make([]byte, len(a))
	for i := range a {
		c[i] = a[i] ^ b[i]
	}
	return c
}
func split(b []byte) [][]byte {
	n := (len(b) + 1) / 2
	a := bytes.Clone(b[:n])
	c := make([]byte, n)
	copy(c, b[n:])
	return [][]byte{a, c, xor(a, c)}
}
func recoverData(parts [][]byte, id string) ([]byte, error) {
	for i := 0; i < 3; i++ {
		j := (i + 1) % 3
		if len(parts[i]) == 0 || len(parts[i]) != len(parts[j]) {
			continue
		}
		p := [3][]byte{}
		p[i] = parts[i]
		p[j] = parts[j]
		p[(i+2)%3] = xor(p[i], p[j])
		b := append(bytes.Clone(p[0]), p[1]...)
		if sum(b) == id {
			return b, nil
		}
		if b[len(b)-1] == 0 && sum(b[:len(b)-1]) == id {
			return b[:len(b)-1], nil
		}
	}
	return nil, errors.New("no two fragments match trusted digest")
}
func archive(args []string) {
	need(len(args) == 6)
	mode, file, id := args[0], args[1], args[2]
	need(regexp.MustCompile("^[a-f0-9]{64}$").MatchString(id))
	paths := make([]string, 3)
	var dirs []os.FileInfo
	for i, d := range args[3:] {
		s, e := os.Stat(d)
		check(e)
		need(s.IsDir())
		for _, prev := range dirs {
			need(!os.SameFile(s, prev))
		}
		dirs = append(dirs, s)
		paths[i] = filepath.Join(d, id+fmt.Sprint(".", i))
	}
	var data []byte
	var e error
	if mode == "distribute" {
		need(strings.HasSuffix(file, ".archive"))
		data, e = read(file)
		check(e)
		need(sum(data) == id)
	} else {
		need(mode == "restore" || mode == "repair")
		p := make([][]byte, 3)
		for i, d := range paths {
			p[i], _ = read(d)
		}
		data, e = recoverData(p, id)
		check(e)
		if mode == "restore" {
			check(put(file, data, false))
			return
		}
	}
	for i, b := range split(data) {
		check(put(paths[i], b, mode == "repair"))
	}
}
func main() {
	defer func() {
		if e := recover(); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
	}()
	args := os.Args[1:]
	need(len(args) > 0)
	if args[0] == "route" {
		route(args[1:])
		return
	}
	if args[0] == "digest" {
		need(len(args) == 2)
		b, e := read(args[1])
		check(e)
		fmt.Println(sum(b))
		return
	}
	archive(args)
}
