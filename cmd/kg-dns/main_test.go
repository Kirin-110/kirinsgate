package main

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildReplyAAndTXT(t *testing.T) {
	// Minimal DNS query for "dns.example.org"
	qname := []byte{3, 'd', 'n', 's', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0}
	makeQuery := func(qtype uint16) []byte {
		q := make([]byte, 12)
		q[0], q[1] = 0x12, 0x34 // txid
		q[2] = 0x01             // RD=1
		q[5] = 0x01             // QDCOUNT=1
		q = append(q, qname...)
		tail := make([]byte, 4)
		binary.BigEndian.PutUint16(tail[0:2], qtype)
		binary.BigEndian.PutUint16(tail[2:4], 1) // IN
		return append(q, tail...)
	}

	ip := net.ParseIP("203.0.113.42").To4()
	aResp := buildReply(makeQuery(1), ip)
	if len(aResp) < 12 || aResp[0] != 0x12 || aResp[1] != 0x34 || binary.BigEndian.Uint16(aResp[6:8]) != 1 {
		t.Fatalf("bad A reply header: %x", aResp)
	}
	if !net.IP(aResp[len(aResp)-4:]).Equal(ip) {
		t.Fatalf("A reply IP mismatch: %v", net.IP(aResp[len(aResp)-4:]))
	}

	txtResp := buildReply(makeQuery(16), ip)
	if len(txtResp) < 12 || binary.BigEndian.Uint16(txtResp[6:8]) != 1 {
		t.Fatalf("bad TXT reply: %x", txtResp)
	}
	want := "203.0.113.42"
	if got := string(txtResp[len(txtResp)-len(want):]); got != want {
		t.Fatalf("TXT reply = %q, want %q", got, want)
	}
}
