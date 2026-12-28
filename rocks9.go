package main

/*
#include <stdint.h>
#include <stdlib.h>
void* store_open(char*, uint8_t,void**);
void store_close(void*);
void store_free(void*);
void* store_read(void*,void*,size_t,size_t*,void**);
void* rocksdb_writebatch_create(void);
void rocksdb_writebatch_put(void*,const char*,size_t,const char*,size_t);
void store_commit(void*,void*,size_t,void*,uint64_t,uint8_t,void*,void**);
void store_prune(void*,uint64_t,void**);
uint64_t store_first(void*);
size_t store_codec(void*,size_t,void*,size_t,int);
*/
import "C"
import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

type store9 struct {
	ptr  unsafe.Pointer
	path string
	keep int64
}

func dbError9(p unsafe.Pointer) error {
	if p == nil {
		return nil
	}
	defer C.store_free(p)
	return fmt.Errorf("RocksDB: %s", C.GoString((*C.char)(p)))
}
func open9(path string, create bool) (*store9, error) {
	keep := int64(90 * 86400)
	if text := os.Getenv("MSL_KEEP_SECONDS"); text != "" {
		v, e := strconv.ParseInt(text, 10, 64)
		if e != nil || v < 0 {
			return nil, fmt.Errorf("invalid retention")
		}
		keep = v
	}
	name := C.CString(path)
	defer C.free(unsafe.Pointer(name))
	var err unsafe.Pointer
	var flag C.uint8_t
	if create {
		flag = 1
	}
	db := C.store_open(name, flag, &err)
	if e := dbError9(err); e != nil {
		return nil, e
	}
	if db == nil {
		return nil, denied
	}
	return &store9{db, path, keep}, nil
}
func (d *store9) close() {
	if d.ptr != nil {
		C.store_close(d.ptr)
		d.ptr = nil
	}
}
func (d *store9) get(key string) ([]byte, error) {
	var size C.size_t
	var err unsafe.Pointer
	p := C.store_read(d.ptr, unsafe.Pointer(unsafe.StringData(key)), C.size_t(len(key)), &size, &err)
	if p != nil {
		defer C.store_free(p)
	}
	if e := dbError9(err); e != nil {
		return nil, e
	}
	if p == nil {
		return nil, os.ErrNotExist
	}
	if size > 140<<20 {
		return nil, denied
	}
	return C.GoBytes(p, C.int(size)), nil
}
func (d *store9) first() int64 { return int64(C.store_first(d.ptr)) }
func version9(h int64) string  { return "v" + string(binary.BigEndian.AppendUint64(nil, uint64(h))) }
func (d *store9) commit(s Snapshot5, raw []byte, checkpoint bool) error {
	return d.commit211(s, raw, checkpoint, nil)
}
func (d *store9) commit211(s Snapshot5, raw []byte, checkpoint bool, records map[string][]byte) error {
	var err unsafe.Pointer
	var flag C.uint8_t
	if checkpoint {
		flag = 1
	}
	if len(raw) == 0 || s.Height < 0 || !valid8(s) {
		return denied
	}
	root := digest5(s)
	// The Rust commit takes ownership of the batch. RocksDB copies each key and value.
	batch := C.rocksdb_writebatch_create()
	for key, v := range records {
		C.rocksdb_writebatch_put(batch, (*C.char)(unsafe.Pointer(unsafe.StringData(key))), C.size_t(len(key)), (*C.char)(unsafe.Pointer(unsafe.SliceData(v))), C.size_t(len(v)))
	}
	C.store_commit(d.ptr, unsafe.Pointer(&raw[0]), C.size_t(len(raw)), unsafe.Pointer(&root[0]), C.uint64_t(s.Height), flag, batch, &err)
	return dbError9(err)
}

const max9 = 128 << 20

func codec9(dst, src []byte, level int) int {
	if len(dst) == 0 || len(src) == 0 {
		return 0
	}
	return int(C.store_codec(unsafe.Pointer(&dst[0]), C.size_t(len(dst)), unsafe.Pointer(&src[0]), C.size_t(len(src)), C.int(level)))
}
func encode9(s Snapshot5, level int) ([]byte, error) {
	b, e := json.Marshal(s)
	if e != nil || len(b) >= max9 {
		return nil, denied
	}
	raw := make([]byte, 40+len(b)+len(b)/128+1024)
	copy(raw, "MS9Z")
	binary.BigEndian.PutUint32(raw[4:], uint32(len(b)))
	digest := sha256.Sum256(b)
	copy(raw[8:], digest[:])
	n := codec9(raw[40:], b, level)
	if n == 0 {
		return nil, denied
	}
	return raw[:40+n], nil
}
func decode9(raw []byte, s *Snapshot5) error {
	if len(raw) < 41 || string(raw[:4]) != "MS9Z" {
		return denied
	}
	n := binary.BigEndian.Uint32(raw[4:])
	if n == 0 || n >= max9 {
		return denied
	}
	b := make([]byte, n)
	if codec9(b, raw[40:], 0) != int(n) {
		return denied
	}
	h := sha256.Sum256(b)
	if !bytes.Equal(raw[8:40], h[:]) {
		return denied
	}
	return json.Unmarshal(b, s)
}
func checked9(raw, root []byte, net string, h int64) (s Snapshot5, err error) {
	defer func() {
		if recover() != nil {
			err = denied
		}
	}()
	if decode9(raw, &s) != nil || s.Network != net || s.Height != h || !valid8(s) || !roster5(s.Members) || !bytes.Equal(digest5(s), root) {
		return s, denied
	}
	return s, nil
}
func (d *store9) load(net string) (Snapshot5, error) {
	var zero Snapshot5
	h, e := d.get("height")
	if e != nil || len(h) != 8 {
		return zero, fmt.Errorf("missing or invalid RocksDB head")
	}
	root, e := d.get("root")
	if e != nil {
		return zero, e
	}
	for i, k := range []string{"state", "mirror"} {
		raw, e := d.get(k)
		if e != nil {
			continue
		}
		s, e := checked9(raw, root, net, int64(binary.BigEndian.Uint64(h)))
		if e != nil {
			continue
		}
		if i == 1 {
			e = d.commit(s, raw, false)
		}
		return s, e
	}
	return zero, fmt.Errorf("no valid state matches stored height, network and root")
}
func legacy9(path string, s Snapshot5) (Snapshot5, error) {
	db, e := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second, ReadOnly: true})
	if e != nil {
		return s, e
	}
	defer db.Close()
	e = db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket6)
		if b == nil {
			return denied
		}
		for _, k := range []string{"state", "mirror"} {
			var v Snapshot5
			if inflate6(b.Get([]byte(k)), &v) == nil && v.Network == s.Network && v.Height > 0 && valid8(v) && roster5(v.Members) && bytes.Equal(digest5(v), b.Get([]byte("root"))) {
				s = v
				return nil
			}
		}
		return denied
	})
	return s, e
}

// Only publish a new database after a successful durable write and read-back.
func init9(dir string, s Snapshot5) error {
	stage, e := os.MkdirTemp(dir, ".rocks9-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	d, e := open9(stage, true)
	if e != nil {
		return e
	}
	raw, e := encode9(s, 3)
	if e == nil {
		e = d.commit(s, raw, false)
	}
	if e == nil {
		_, e = d.load(s.Network)
	}
	d.close()
	if e != nil {
		return e
	}
	if e = os.Rename(stage, filepath.Join(dir, "state9.rocks")); e != nil {
		return e
	}
	fd, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer fd.Close()
	return fd.Sync()
}
func attach9(dir string, f Founding) (*store9, Snapshot5, error) {
	s := start5(f)
	path := filepath.Join(dir, "state9.rocks")
	marker := filepath.Join(dir, "STORAGE9")
	if _, e := os.Stat(path); os.IsNotExist(e) {
		if _, e = os.Stat(marker); !os.IsNotExist(e) {
			return nil, s, fmt.Errorf("RocksDB missing after cutover; restore verified backup")
		}
		old := filepath.Join(dir, "state6.db")
		if _, e = os.Stat(old); e == nil {
			s, e = legacy9(old, s)
			if e != nil {
				return nil, s, e
			}
		} else if !os.IsNotExist(e) {
			return nil, s, e
		}
		if e = init9(dir, s); e != nil {
			return nil, s, e
		}
	}
	d, e := open9(path, false)
	if e != nil {
		return nil, s, e
	}
	s, e = d.load(f.net())
	if e == nil {
		e = replaceSync(marker, f.net())
	}
	if e != nil {
		d.close()
		return nil, s, e
	}
	return d, s, nil
}
func (d *store9) checkpoint(h int64, net string) (Snapshot5, error) {
	v, e := d.get(version9(h))
	if e != nil {
		return Snapshot5{}, e
	}
	if len(v) < 33 {
		return Snapshot5{}, denied
	}
	return checked9(v[32:], v[:32], net, h)
}
func verifyArchive9(path string, want Snapshot5) error {
	var a Archive
	if read(path, &a) != nil || len(a.IV) != 12 || a.Height != int(want.Height) || a.Digest != hash(want) {
		return denied
	}
	n := &Node{G: Genesis{Protocol: "MSL6/" + want.Network}}
	box, e := a.cipher(n)
	if e != nil {
		return e
	}
	raw, e := box.Open(nil, a.IV, a.Box, a.context(n))
	if e != nil {
		return e
	}
	var restored Snapshot5
	if inflate6(raw, &restored) != nil || hash(restored) != a.Digest || !valid8(restored) || !bytes.Equal(digest5(restored), digest5(want)) {
		return denied
	}
	return nil
}
func (d *store9) prune(head Snapshot5) error {
	for range 4 {
		h := d.first()
		if h < 0 {
			return denied
		}
		if h == 0 || h > head.Height-128 {
			return nil
		}
		old, e := d.checkpoint(h, head.Network)
		if e != nil {
			return e
		}
		if old.Reg.Now <= 0 || head.Reg.Now-old.Reg.Now < d.keep {
			return nil
		}
		if os.Getenv("MSL_BACKUP_KEY") == "" {
			return fmt.Errorf("pruning deferred: no backup key")
		}
		n := &Node{dir: filepath.Dir(d.path)}
		dirs := n.targets()
		if len(dirs) < 2 {
			return fmt.Errorf("pruning deferred: second archive required")
		}
		var files []os.FileInfo
		for _, dir := range dirs {
			file := filepath.Join(dir, fmt.Sprintf("msl6-%s-%d.archive", head.Network, h))
			st, e := os.Stat(file)
			if e != nil {
				return e
			}
			for _, other := range files {
				if os.SameFile(st, other) {
					return denied
				}
			}
			files = append(files, st)
			if e = verifyArchive9(file, old); e != nil {
				return fmt.Errorf("archive verification failed at %d: %w", h, e)
			}
		}
		var err unsafe.Pointer
		C.store_prune(d.ptr, C.uint64_t(h), &err)
		if e = dbError9(err); e != nil {
			return e
		}
	}
	return nil
}
func storageCLI9(dir string) {
	f := load5(dir)
	d, e := open9(filepath.Join(dir, "state9.rocks"), false)
	must(e)
	defer d.close()
	s, e := d.load(f.net())
	must(e)
	if os.Args[1] == "prune9" {
		must(d.prune(s))
	}
	if os.Args[1] == "verify9" || os.Args[1] == "archive9" {
		if len(os.Args) < 4 {
			panic("specify checkpoint height")
		}
		h, e := strconv.ParseInt(os.Args[3], 10, 64)
		must(e)
		s, e = d.checkpoint(h, f.net())
		must(e)
	}
	if os.Args[1] == "archive9" {
		if len(os.Args) != 5 || os.Args[4] != hex.EncodeToString(digest5(s)) || os.Getenv("MSL_BACKUP_KEY") == "" {
			panic("archive9 HOME HEIGHT TRUSTED_APP_HASH requires backup key")
		}
		must(archive6(dir, s))
		for _, dest := range (&Node{dir: dir}).targets() {
			must(verifyArchive9(filepath.Join(dest, fmt.Sprintf("msl6-%s-%d.archive", s.Network, s.Height)), s))
		}
	}
	out := d.info9()
	out["selected"] = map[string]any{"height": s.Height, "appHash": hex.EncodeToString(digest5(s))}
	fmt.Println(string(enc(out)))
}
func (d *store9) info9() map[string]any {
	b, e := d.get("height")
	if e != nil || len(b) != 8 {
		return map[string]any{"error": "head unavailable"}
	}
	root, e := d.get("root")
	if e != nil {
		return map[string]any{"error": "root unavailable"}
	}
	out := map[string]any{"height": binary.BigEndian.Uint64(b), "appHash": hex.EncodeToString(root), "oldestCheckpoint": d.first(), "retentionSeconds": d.keep, "engine": "RocksDB", "codec": "Zstandard"}
	if b, e := d.get("pruned"); e == nil && len(b) == 8 {
		out["prunedThrough"] = binary.BigEndian.Uint64(b)
	}
	if v, e := d.get("plain-size"); e == nil && len(v) == 4 {
		out["stateJsonBytes"] = binary.BigEndian.Uint32(v)
	}
	if v, e := d.get("frame-size"); e == nil && len(v) == 8 {
		out["stateZstdBytes"] = binary.BigEndian.Uint64(v)
	}
	out["archiveKeyConfigured"] = os.Getenv("MSL_BACKUP_KEY") != ""
	out["extraTargetsConfigured"] = len(filepath.SplitList(os.Getenv("MSL_REPLICAS")))
	return out
}

func migrateCLI9(dir string) {
	f := load5(dir)
	fd, e := os.Open(dir)
	must(e)
	defer fd.Close()
	must(syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	if _, e := os.Stat(filepath.Join(dir, "state6.db")); e != nil {
		panic("missing v8.1 state")
	}
	d, s, e := attach9(dir, f)
	must(e)
	defer d.close()
	fmt.Println("Verified RocksDB head", s.Height, hex.EncodeToString(digest5(s)))
}
