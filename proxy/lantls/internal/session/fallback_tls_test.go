package session

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// TestFallbackBackendTLSConfigPinsCurves checks the fallback
// backend config carries the production curve preference list.
// The config is built outside the transport constructors, so
// without an explicit pin it would ride the stdlib defaults —
// which drifted in Go 1.27.5 (a P-384 key share alongside the
// X25519MLKEM768 hybrid).
func TestFallbackBackendTLSConfigPinsCurves(t *testing.T) {
	cfg := fallbackBackendTLSConfig("example.com")

	want := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
	}
	if len(cfg.CurvePreferences) != len(want) {
		t.Fatalf("CurvePreferences = %v, want %v", cfg.CurvePreferences, want)
	}
	for i := range want {
		if cfg.CurvePreferences[i] != want[i] {
			t.Fatalf("CurvePreferences = %v, want %v", cfg.CurvePreferences, want)
		}
	}

	if cfg.InsecureSkipVerify {
		t.Error("named backend must keep certificate verification")
	}

	if noSNI := fallbackBackendTLSConfig(""); !noSNI.InsecureSkipVerify {
		t.Error("empty server name must keep the loopback no-verify behaviour")
	}
}

// captureFirstClientHello accepts one TCP connection, reads the
// first TLS record(s) until a complete ClientHello handshake
// message is assembled, and returns the handshake bytes.
func captureFirstClientHello(t *testing.T, ln net.Listener) []byte {
	t.Helper()

	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	var hello []byte
	need := -1
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			t.Fatalf("read record header: %v", err)
		}
		recLen := int(binary.BigEndian.Uint16(header[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("read record body: %v", err)
		}
		if need < 0 {
			if len(body) < 4 || body[0] != 1 {
				t.Fatalf("first handshake message is not a ClientHello")
			}
			need = 4 + int(body[1])<<16 + int(body[2])<<8 + int(body[3])
		}
		hello = append(hello, body...)
		if len(hello) >= need {
			return hello[:need]
		}
	}
}

// clientHelloExtensions parses a ClientHello handshake message
// into its extension map.
func clientHelloExtensions(t *testing.T, hello []byte) map[uint16][]byte {
	t.Helper()

	if len(hello) < 4+2+32 {
		t.Fatalf("short ClientHello")
	}
	p := hello[4:]
	p = p[2+32:] // version + random

	skip := func(n int) {
		if len(p) < n {
			t.Fatalf("truncated ClientHello")
		}
		p = p[n:]
	}
	lengthPrefixed := func() {
		if len(p) < 1 {
			t.Fatalf("truncated ClientHello")
		}
		skip(1 + int(p[0]))
	}

	lengthPrefixed() // session id
	if len(p) < 2 {
		t.Fatalf("truncated ClientHello")
	}
	skip(2 + int(binary.BigEndian.Uint16(p))) // cipher suites
	lengthPrefixed()                          // compression methods

	if len(p) < 2 {
		t.Fatalf("truncated ClientHello")
	}
	exts := p[2:]
	out := make(map[uint16][]byte)
	for len(exts) >= 4 {
		typ := binary.BigEndian.Uint16(exts)
		l := int(binary.BigEndian.Uint16(exts[2:]))
		if 4+l > len(exts) {
			break
		}
		out[typ] = exts[4 : 4+l]
		exts = exts[4+l:]
	}
	return out
}

// TestFallbackBackendKeyShares is the wire-level regression
// test for the fallback hop: a client built from
// fallbackBackendTLSConfig must emit the historical key shares
// (X25519MLKEM768 + X25519) — the exact behaviour Go 1.27.5's
// new stdlib default would have changed to
// X25519MLKEM768 + P-384 on this previously unpinned path.
func TestFallbackBackendKeyShares(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	helloCh := make(chan []byte, 1)
	go func() {
		helloCh <- captureFirstClientHello(t, ln)
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	client := tls.Client(raw, fallbackBackendTLSConfig("localhost"))
	// The handshake cannot complete (the recorder never answers);
	// the ClientHello is all this test needs.
	_ = client.Handshake()
	_ = client.Close()

	hello := <-helloCh
	exts := clientHelloExtensions(t, hello)

	rawShares, ok := exts[51]
	if !ok || len(rawShares) < 2 {
		t.Fatal("key_share extension missing")
	}
	var groups []uint16
	list := rawShares[2:]
	for len(list) >= 4 {
		group := binary.BigEndian.Uint16(list)
		klen := int(binary.BigEndian.Uint16(list[2:]))
		groups = append(groups, group)
		if 4+klen > len(list) {
			break
		}
		list = list[4+klen:]
	}

	want := []uint16{0x11ec, 0x001d}
	if len(groups) != len(want) {
		t.Fatalf("fallback key share groups = %04x, want %04x", groups, want)
	}
	for i := range want {
		if groups[i] != want[i] {
			t.Fatalf("fallback key share groups = %04x, want %04x", groups, want)
		}
	}
}
