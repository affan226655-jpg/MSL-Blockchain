package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	cjson "github.com/cometbft/cometbft/libs/json"
	cm "github.com/cometbft/cometbft/types"
	"os"
	"path/filepath"
	"sort"
)

//go:embed archive13.html
var page13 []byte

//go:embed ops12/observer.json
var trust13 []byte

func pinned13() config12 { var c config12; must(json.Unmarshal(trust13, &c)); return c }

type block13 struct {
	Height       int64
	Hash, Time   string
	Transactions int
}
type account13 struct {
	Address, Balance string
	Shard            int
}
type archive13 struct {
	Network, Root string
	Height        int64
	Blocks        []block13
	Payments      []Payment5
	Accounts      []account13
	Validators    []string
	Shards        int
}

func index13(dir string) (out archive13, err error) {
	defer func() {
		if recover() != nil {
			err = denied
		}
	}()
	c := pinned13()
	var r Record111
	if read(filepath.Join(dir, "block140.json"), &r) != nil || r.verify(c.Network, c.Pin) != nil || r.State.Height != 140 {
		return out, denied
	}
	s := r.State
	out = archive13{Network: c.Network, Root: root11(s), Height: s.Height, Payments: s.History, Shards: s.Plan.Count}
	for id, ac := range s.Ledger.Accounts {
		out.Accounts = append(out.Accounts, account13{id, ac.Balance, lane11(id, s.Plan.Count)})
	}
	sort.Slice(out.Accounts, func(i, j int) bool { return out.Accounts[i].Address < out.Accounts[j].Address })
	for _, m := range s.Members {
		out.Validators = append(out.Validators, b64(m.Validator))
	}
	f, e := os.Open(filepath.Join(dir, "blocks.jsonl.gz"))
	if e != nil {
		return out, e
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		return out, e
	}
	defer gz.Close()
	scan := bufio.NewScanner(gz)
	scan.Buffer(make([]byte, 4096), maxLine39)
	var prev []byte
	i := 0
	for scan.Scan() {
		var b cm.Block
		if cjson.Unmarshal(scan.Bytes(), &b) != nil || b.ValidateBasic() != nil || b.Height != int64(len(out.Blocks)+1) || b.Height > s.Height || b.ChainID != "msl6-"+c.Network[:32] || !bytes.Equal(prev, b.LastBlockID.Hash) {
			return out, denied
		}
		prev = b.Hash()
		out.Blocks = append(out.Blocks, block13{b.Height, hex.EncodeToString(prev), b.Time.UTC().Format("2006-01-02 15:04:05"), len(b.Txs)})
		for _, raw := range b.Txs {
			var m Item5
			if bytes.HasPrefix(raw, magic39) {
				if !s.decode39(raw, &m) {
					return out, denied
				}
			} else if json.Unmarshal(raw, &m) != nil {
				return out, denied
			}
			if m.Transfer == nil {
				continue
			}
			if i >= len(s.History) || hash(*m.Transfer) != s.History[i].ID || s.History[i].Height != b.Height {
				return out, denied
			}
			i++
		}
	}
	var end cm.SignedHeader
	if scan.Err() != nil || int64(len(out.Blocks)) != s.Height || i != len(s.History) || cjson.Unmarshal(r.Header, &end) != nil || !bytes.Equal(end.LastBlockID.Hash, prev) {
		return out, denied
	}
	return out, nil
}
func export13(dir string) {
	data, e := index13(dir)
	must(e)
	if len(os.Args) == 3 {
		fmt.Println(string(enc(data)))
		return
	}
	if len(os.Args) != 4 {
		panic("archive13 EVIDENCE [NEW_HTML]")
	}
	file, e := os.OpenFile(os.Args[3], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(e)
	_, e = file.Write(bytes.Replace(page13, []byte("/*ARCHIVE*/"), enc(data), 1))
	must(e)
	must(file.Sync())
	must(file.Close())
}
