package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/asn1"
	"errors"
	p "github.com/miekg/pkcs11"
	"io"
	"os"
	"strings"
	"syscall"
)

// PKCS #11 v3 mechanism identifiers, absent from the binding's older headers.
const edwardsKeygen = 0x1055
const eddsa = 0x1057

type token struct {
	ctx *p.Ctx
	s   p.SessionHandle
	key p.ObjectHandle
}

func openToken() (*token, error) {
	mod, label := os.Getenv("MSL_MODULE"), os.Getenv("MSL_TOKEN")
	pin, e := readPIN38(os.Getenv("MSL_PIN_FILE"))
	defer clear(pin)
	if e != nil || mod == "" || label == "" || len(pin) == 0 {
		return nil, errors.New("missing PKCS11 configuration")
	}
	c := p.New(mod)
	if c == nil {
		return nil, errors.New("module unavailable")
	}
	if e = c.Initialize(); e != nil {
		return nil, e
	}
	slots, e := c.GetSlotList(true)
	if e != nil {
		return nil, e
	}
	for _, slot := range slots {
		info, e := c.GetTokenInfo(slot)
		if e != nil || strings.TrimSpace(info.Label) != label {
			continue
		}
		s, e := c.OpenSession(slot, p.CKF_SERIAL_SESSION|p.CKF_RW_SESSION)
		if e != nil {
			return nil, e
		}
		if e = c.Login(s, p.CKU_USER, strings.TrimRight(string(pin), "\r\n")); e != nil {
			return nil, e
		}
		return &token{c, s, 0}, nil
	}
	return nil, errors.New("token unavailable")
}
func (t *token) close() {
	t.ctx.Logout(t.s)
	t.ctx.CloseSession(t.s)
	t.ctx.Finalize()
	t.ctx.Destroy()
}
func (t *token) create(id []byte) ([]byte, error) {
	a := p.NewAttribute
	common := []*p.Attribute{a(p.CKA_TOKEN, true), a(p.CKA_ID, id), a(p.CKA_LABEL, "MSL-"+b64(id))}
	pub := append(common, a(p.CKA_VERIFY, true), a(p.CKA_EC_PARAMS, []byte{6, 3, 43, 101, 112}))
	priv := append(common, a(p.CKA_PRIVATE, true), a(p.CKA_SIGN, true), a(p.CKA_SENSITIVE, true), a(p.CKA_EXTRACTABLE, false))
	obj, k, e := t.ctx.GenerateKeyPair(t.s, []*p.Mechanism{p.NewMechanism(edwardsKeygen, nil)}, pub, priv)
	if e != nil {
		return nil, e
	}
	t.key = k
	attrs, e := t.ctx.GetAttributeValue(t.s, obj, []*p.Attribute{a(p.CKA_EC_POINT, nil)})
	if e != nil {
		return nil, e
	}
	raw := attrs[0].Value
	if len(raw) != 32 {
		var point []byte
		rest, e := asn1.Unmarshal(raw, &point)
		if e != nil || len(rest) != 0 || len(point) != 32 {
			return nil, errors.New("expected Ed25519 public key")
		}
		raw = point
	}
	return raw, nil
}
func (t *token) selectID(id []byte) error {
	if len(id) != 16 {
		return errors.New("bad token id")
	}
	if e := t.ctx.FindObjectsInit(t.s, []*p.Attribute{p.NewAttribute(p.CKA_CLASS, p.CKO_PRIVATE_KEY), p.NewAttribute(p.CKA_ID, id)}); e != nil {
		return e
	}
	defer t.ctx.FindObjectsFinal(t.s)
	objs, _, e := t.ctx.FindObjects(t.s, 2)
	if e != nil || len(objs) != 1 {
		return errors.New("expected one private key")
	}
	t.key = objs[0]
	return nil
}
func (t *token) sign(data []byte) ([]byte, error) {
	if e := t.ctx.SignInit(t.s, []*p.Mechanism{p.NewMechanism(eddsa, nil)}, t.key); e != nil {
		return nil, e
	}
	return t.ctx.Sign(t.s, data)
}
func (t *token) check(pub []byte) bool {
	if !t.protected38() {
		return false
	}
	m := random(32)
	sig, e := t.sign(m)
	return e == nil && len(pub) == 32 && ed25519.Verify(pub, m, sig)
}

// Reject keys with unknown provenance, including keys made nonexportable only after import.
func (t *token) protected38() bool {
	checks := []uint{p.CKA_TOKEN, p.CKA_PRIVATE, p.CKA_SIGN, p.CKA_LOCAL, p.CKA_SENSITIVE, p.CKA_ALWAYS_SENSITIVE, p.CKA_NEVER_EXTRACTABLE, p.CKA_EXTRACTABLE}
	var req []*p.Attribute
	for _, attr := range checks {
		req = append(req, p.NewAttribute(attr, nil))
	}
	got, e := t.ctx.GetAttributeValue(t.s, t.key, req)
	if e != nil || len(got) != len(checks) {
		return false
	}
	for i, a := range got {
		want := byte(1)
		if checks[i] == p.CKA_EXTRACTABLE {
			want = 0
		}
		if a == nil || a.Type != checks[i] || len(a.Value) != 1 || a.Value[0] != want {
			return false
		}
	}
	return true
}
func readPIN38(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 4096 {
		return nil, errors.New("require owner-only PIN file")
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) > 4096 || len(bytes.TrimRight(b, "\r\n")) == 0 {
		clear(b)
		return nil, errors.New("invalid PIN file")
	}
	return b, nil
}
