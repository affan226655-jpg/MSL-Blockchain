package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Build a new file only after checking the entire stream. Limit JSON expansion
// per block and per archive. Never install a recovered file over a node.
const maxLine39 = 32 << 20
const maxStream39 = 4 << 30

func file39(dest string, write func(io.Writer) error) error {
	f, e := os.CreateTemp(filepath.Dir(dest), ".msl39-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = write(f); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Link(f.Name(), dest)
}
func archive39(src, dest string, r Record111, net, pin string, pack bool) (err error) {
	defer func() {
		if recover() != nil {
			err = denied
		}
	}()
	if r.verify(net, pin) != nil {
		return denied
	}
	var end cm.SignedHeader
	if cjson.Unmarshal(r.Header, &end) != nil {
		return denied
	}
	f, e := os.Open(src)
	if e != nil {
		return e
	}
	defer f.Close()
	return file39(dest, func(w io.Writer) error {
		var in io.Reader = f
		var z *gzip.Writer
		if pack {
			z = gzip.NewWriter(w)
			w = z
		} else {
			rd, e := gzip.NewReader(f)
			if e != nil {
				return e
			}
			defer rd.Close()
			in = rd
		}
		limited := &io.LimitedReader{R: in, N: maxStream39 + 1}
		sc := bufio.NewScanner(limited)
		sc.Buffer(make([]byte, 65536), maxLine39)
		var last []byte
		var height int64
		for sc.Scan() {
			height++
			var b cm.Block
			if height > r.State.Height || cjson.Unmarshal(sc.Bytes(), &b) != nil || b.ValidateBasic() != nil || b.Height != height || b.ChainID != end.ChainID || !bytes.Equal(b.LastBlockID.Hash, last) {
				return denied
			}
			last = b.Hash()
			if _, e := w.Write(sc.Bytes()); e != nil {
				return e
			}
			if _, e := io.WriteString(w, "\n"); e != nil {
				return e
			}
		}
		if sc.Err() != nil || limited.N == 0 || height != r.State.Height || !bytes.Equal(last, end.LastBlockID.Hash) {
			return denied
		}
		if z != nil {
			return z.Close()
		}
		return nil
	})
}

// Only rewrite the named keys in a stock CometBFT config. Leave peer,
// key, RPC and storage settings intact. Reject ambiguous or incomplete input.
func profile39(src, dest string) error {
	raw, e := os.ReadFile(src)
	if e != nil {
		return e
	}
	fields := map[string]string{"mempool.size": "50000", "mempool.max_txs_bytes": "268435456", "mempool.max_tx_bytes": "256000", "mempool.recheck": "true", "consensus.timeout_commit": `"2s"`, "consensus.skip_timeout_commit": "false"}
	lines := strings.Split(string(raw), "\n")
	done := map[string]bool{}
	section := ""
	for i, line := range lines {
		text := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if strings.HasPrefix(text, "[") {
			section = strings.Trim(text, "[] ")
			continue
		}
		k, _, ok := strings.Cut(text, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		name := section + "." + k
		if v, match := fields[name]; match {
			if done[name] {
				return denied
			}
			done[name] = true
			lines[i] = k + " = " + v
		}
	}
	if len(done) != len(fields) {
		return denied
	}
	return file39(dest, func(w io.Writer) error { _, e := io.WriteString(w, strings.Join(lines, "\n")); return e })
}
func storageCLI39(args []string) {
	if args[1] == "profile39" && len(args) == 4 {
		must(profile39(args[2], args[3]))
		return
	}
	if args[1] != "blocks39" || len(args) != 8 || (args[2] != "pack" && args[2] != "unpack") {
		panic("blocks39 pack|unpack INPUT NEW_OUTPUT SIGNED_RECORD NETWORK PIN or profile39 CONFIG NEW_CONFIG")
	}
	var r Record111
	must(read(args[5], &r))
	must(archive39(args[3], args[4], r, args[6], args[7], args[2] == "pack"))
	fmt.Println(string(enc(map[string]any{"verifiedHeight": r.State.Height, "network": args[6]})))
}
