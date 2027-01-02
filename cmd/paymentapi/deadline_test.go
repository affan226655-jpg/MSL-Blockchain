package main

import (
	"strings"
	"testing"
)

func TestInvoiceSignedDeadline(t *testing.T) {
	k, a := makeKey(t)
	_, b := makeKey(t)
	network := strings.Repeat("a", 64)
	start, end := int64(100), int64(120)
	legacy := proofState{Net: network, Height: 110, Nonce: 3, Fee: "100000", Balance: "1000000000"}
	old := makeTransfer(t, k, a, b, network, "100000000", legacy)
	if invoiceDeadlineOK(old, legacy, start, end) {
		t.Fatal("legacy unsigned deadline accepted")
	}
	adaptive := legacy
	adaptive.Adaptive = true
	tr := makeTransfer(t, k, a, b, network, "100000000", adaptive)
	if invoiceDeadlineOK(tr, adaptive, start, end) {
		t.Fatal("window after expiry accepted")
	}
	tr.Window.Until = end
	tr.Signature = sign(t, k, tr.message(network))
	if !invoiceDeadlineOK(tr, adaptive, start, end) || !validTransfer(tr, adaptive, network, a, b, tr.Value) {
		t.Fatal("valid invoice deadline rejected")
	}
	adaptive.Height = end
	if invoiceDeadlineOK(tr, adaptive, start, end) {
		t.Fatal("accepted at expiry when next possible block is late")
	}
	adaptive.Height = end - 1
	tr.Window.From = end
	tr.Window.Until = end
	tr.Signature = sign(t, k, tr.message(network))
	if !invoiceDeadlineOK(tr, adaptive, start, end) || !validTransfer(tr, adaptive, network, a, b, tr.Value) {
		t.Fatal("last permissible block rejected")
	}
	adaptive.Height = 110
	tr.Window.From = 111
	tr.Window.Until = 211
	tr.Signature = sign(t, k, tr.message(network))
	if validTransfer(tr, adaptive, network, a, b, tr.Value) {
		t.Fatal("chain's inclusive maximum window mismatch")
	}
}
func TestServerAPICheckoutQR(t *testing.T) {
	_, a := makeKey(t)
	_, b := makeKey(t)
	network := strings.Repeat("a", 64)
	id := "i_" + strings.Repeat("b", 32)
	data := invoiceJSON(invoice{ID: id, Merchant: a, Payer: b, Reference: "order", Amount: "100000000", Status: "pending", Start: 10, Expiry: 20}, network)
	want := "mslapi648:" + network + ":" + id + ":" + a + ":" + b + ":100000000:10:20"
	if data["qr"] != want || data["checkout_qr"] != want || !strings.HasPrefix(data["payment_link"].(string), "mslpay://request?code=") {
		t.Fatal("incompatible legacy QR")
	}
}
