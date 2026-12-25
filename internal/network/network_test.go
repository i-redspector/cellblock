package network

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestAddrs(t *testing.T) {
	seen := make(map[netip.Addr]bool)
	net := netip.MustParsePrefix(subnet)
	for slot := 1; slot <= MaxSlot; slot++ {
		host, container := addrs(slot)
		if host.Masked() != container.Masked() {
			t.Fatalf("slot %d: %s and %s are not on one link", slot, host, container)
		}
		for _, a := range []netip.Addr{host.Addr(), container.Addr()} {
			if !net.Contains(a) || seen[a] {
				t.Fatalf("slot %d: %s is used twice or not in %s", slot, a, net)
			}
			seen[a] = true
		}
	}
}

func TestParsePort(t *testing.T) {
	for in, want := range map[string]string{
		"8080:80":         "127.0.0.1:8080",
		"0.0.0.0:8080:80": "0.0.0.0:8080",
		"[::1]:8080:80":   "[::1]:8080",
	} {
		p, err := ParsePort(in)
		if err != nil || p.Listen.String() != want || p.Container != 80 {
			t.Errorf("ParsePort(%q) = %v, %v", in, p, err)
		}
	}
	for _, in := range []string{"", "80", ":80", "80:", "80:0", "80:65536", "x:80", "host:80:80", "1:2:3:4"} {
		if p, err := ParsePort(in); err == nil {
			t.Errorf("ParsePort(%q) = %v, want an error", in, p)
		}
	}
}

// Each side can stop sending and still receive.
func TestPublishHalfClose(t *testing.T) {
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		c, err := server.Accept()
		if err != nil {
			return
		}
		b, _ := io.ReadAll(c) // returns once the client has closed its side
		c.Write(append(b, " back"...))
		c.Close()
	}()
	target := server.Addr().(*net.TCPAddr).AddrPort()
	l, err := Publish(Port{Listen: netip.MustParseAddrPort("127.0.0.1:0"), Container: target.Port()}, target.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.(net.Listener).Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("there and"))
	c.(*net.TCPConn).CloseWrite()
	if b, err := io.ReadAll(c); string(b) != "there and back" {
		t.Errorf("got %q, %v", b, err)
	}
}
