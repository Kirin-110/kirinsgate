// kg-dns is a tiny, zero-dependency authoritative DNS whoami server for Kirins;Gate.
// Any A or TXT query receives the outbound IPv4 address of the querying recursive DNS resolver
// with TTL=0 and zero logging — allowing Kirins;Gate to detect DNS leaks on your own custom subdomain.
package main

import (
	"encoding/binary"
	"flag"
	"log"
	"net"
)

func main() {
	listen := flag.String("listen", ":5353", "UDP listen address (e.g. :53 or 127.0.0.1:5353)")
	flag.Parse()

	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		log.Fatalf("kg-dns listen %s: %v", *listen, err)
	}
	defer pc.Close()
	log.Printf("kg-dns authoritative whoami responder listening on %s (zero query logging)", *listen)

	buf := make([]byte, 512)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			continue
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		ip4 := udpAddr.IP.To4()
		if ip4 == nil {
			continue
		}
		if resp := buildReply(buf[:n], ip4); resp != nil {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

func buildReply(req []byte, ip4 net.IP) []byte {
	if len(req) < 12 {
		return nil
	}
	qdcount := binary.BigEndian.Uint16(req[4:6])
	if qdcount < 1 {
		return nil
	}
	// Walk QNAME labels starting at byte 12.
	off := 12
	for off < len(req) {
		l := int(req[off])
		if l == 0 {
			off++
			break
		}
		if l&0xc0 != 0 || off+1+l >= len(req) {
			return nil
		}
		off += 1 + l
	}
	if off+4 > len(req) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(req[off : off+2])
	qclass := binary.BigEndian.Uint16(req[off+2 : off+4])
	qEnd := off + 4

	// Build DNS response header: QR=1, AA=1, copy RD, RCODE=0.
	resp := make([]byte, 0, qEnd+32)
	resp = append(resp, req[0], req[1])               // Transaction ID
	resp = append(resp, 0x84|(req[2]&0x01), 0x00)     // QR=1, AA=1, RD preserved, RCODE=0
	resp = append(resp, 0x00, 0x01)                   // QDCOUNT = 1
	if qtype == 1 || qtype == 16 {                    // A (1) or TXT (16)
		resp = append(resp, 0x00, 0x01) // ANCOUNT = 1
	} else {
		resp = append(resp, 0x00, 0x00) // ANCOUNT = 0 (NODATA)
	}
	resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
	resp = append(resp, req[12:qEnd]...)        // Copy Question

	if qtype == 1 && qclass == 1 { // A record
		resp = append(resp, 0xc0, 0x0c) // pointer to QNAME at offset 12
		resp = append(resp, 0x00, 0x01) // TYPE A
		resp = append(resp, 0x00, 0x01) // CLASS IN
		resp = append(resp, 0, 0, 0, 0) // TTL = 0
		resp = append(resp, 0x00, 0x04) // RDLENGTH = 4
		resp = append(resp, ip4[0], ip4[1], ip4[2], ip4[3])
	} else if qtype == 16 && qclass == 1 { // TXT record
		txt := ip4.String()
		resp = append(resp, 0xc0, 0x0c)
		resp = append(resp, 0x00, 0x10) // TYPE TXT
		resp = append(resp, 0x00, 0x01) // CLASS IN
		resp = append(resp, 0, 0, 0, 0) // TTL = 0
		rdlen := len(txt) + 1
		resp = append(resp, byte(rdlen>>8), byte(rdlen))
		resp = append(resp, byte(len(txt)))
		resp = append(resp, txt...)
	}
	return resp
}
