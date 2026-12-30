package main

import (
	"encoding/json"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"math/big"
	"msl.local/executor/mslvm"
	"net/http"
)

func number58(text string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(text, 10)
	if !ok || n.Sign() < 0 || n.BitLen() > 256 || n.String() != text {
		return nil, denied
	}
	return n, nil
}
func (s Snapshot5) action58(q request50) (any, error) {
	v := s.vmState()
	b := s.vmBlock(s.Height)
	if q.Method == "msl_tokens" {
		return v.List(), nil
	}
	if len(q.Params) != 1 || string(q.Params[0]) == "null" {
		return nil, denied
	}
	data := q.Params[0]
	if q.Method != "msl_scanToken" {
		var gas struct{ GasToken, GasCurrency string }
		if json.Unmarshal(data, &gas) != nil || gas.GasToken != "" && gas.GasToken != "MSL" || gas.GasCurrency != "" && gas.GasCurrency != "MSL" {
			return nil, denied
		}
	}
	switch q.Method {
	case "msl_createToken":
		var x struct {
			mslvm.Terms
			Initial, Cap string
		}
		if json.Unmarshal(data, &x) != nil {
			return nil, denied
		}
		var e error
		x.Terms.Initial, e = number58(x.Initial)
		if e != nil {
			return nil, e
		}
		x.Terms.Cap, e = number58(x.Cap)
		if e != nil {
			return nil, e
		}
		code, fee, e := x.Terms.Build()
		if e != nil {
			return nil, e
		}
		return map[string]any{"data": code, "value": hexutil.EncodeBig(fee), "warnings": v.Warnings(mslvm.Token{Name: x.Name, Symbol: x.Symbol, Flags: x.Flags, Kind: x.Kind, FeeBps: x.FeeBps}, common.Address{})}, nil
	case "msl_scanToken":
		var a common.Address
		if json.Unmarshal(data, &a) != nil {
			return nil, denied
		}
		return v.Scan(a), nil
	case "msl_plan", "msl_planData":
		var x struct {
			Owner, User   common.Address
			Budget, Limit hexutil.Uint64
			Count         uint64
		}
		if json.Unmarshal(data, &x) != nil {
			return nil, denied
		}
		if q.Method == "msl_plan" {
			return v.Plans[mslvm.PlanID(x.Owner, x.User)], nil
		}
		plan, err := mslvm.PlanData(x.User, uint64(x.Budget), uint64(x.Limit), x.Count)
		if err != nil || x.User == x.Owner {
			return nil, denied
		}
		return map[string]any{"to": mslvm.PlanHub, "data": plan}, nil
	case "msl_tokenAction", "msl_approveAction":
		var x struct {
			Contract, From, To common.Address
			Op, ID, Amount     string
		}
		if json.Unmarshal(data, &x) != nil {
			return nil, denied
		}
		id, e := number58(x.ID)
		if e != nil {
			return nil, e
		}
		n, e := number58(x.Amount)
		if e != nil {
			return nil, e
		}
		payload, e := v.Action(x.Contract, x.Op, x.From, x.To, id, n)
		if e != nil {
			return nil, e
		}
		if q.Method == "msl_approveAction" {
			return v.Approval(b, x.Contract, payload)
		}
		return payload, nil
	}
	return nil, denied
}

// Read-only views for MSL Pay. Compute calls only for a selected registered
// token on a mirror. The endpoint never accepts a key or signature.
func (g *gateway50) asset58(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json")
	s := g.latest.Load()
	if s == nil || !s.vmBlock(s.Height).Native58 {
		w.WriteHeader(503)
		return
	}
	v := s.vmState()
	out := map[string]any{"network": s.Network, "height": s.Height, "gas": "MSL"}
	query := r.URL.Query()
	if query.Get("contract") == "" {
		out["tokens"] = v.List()
		w.Write(enc(out))
		return
	}
	if !common.IsHexAddress(query.Get("contract")) || !common.IsHexAddress(query.Get("owner")) {
		w.WriteHeader(400)
		return
	}
	c := common.HexToAddress(query.Get("contract"))
	a := common.HexToAddress(query.Get("owner"))
	id, e := number58(query.Get("id"))
	if e != nil {
		w.WriteHeader(400)
		return
	}
	call, e := v.Action(c, "balance", a, common.Address{}, id, new(big.Int))
	if e != nil {
		w.WriteHeader(404)
		return
	}
	res, _, e := v.Call(s.vmBlock(s.Height), a, &c, call, new(big.Int), 150000)
	if e != nil || len(res) != 32 {
		w.WriteHeader(422)
		return
	}
	out["token"] = v.Tokens[c]
	out["balance"] = new(big.Int).SetBytes(res).String()
	out["warnings"] = v.Warnings(v.Tokens[c], c)
	w.Write(enc(out))
}
