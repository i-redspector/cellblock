package network

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Port is a port of a container that can be reached through the host.
type Port struct {
	Listen    netip.AddrPort // on the host
	Container uint16
}

// ParsePort parses [address:]port:containerPort. Without an address the port
// is open to this machine only.
func ParsePort(s string) (Port, error) {
	bad := func() (Port, error) {
		return Port{}, fmt.Errorf("invalid port %q, want [address:]port:containerPort", s)
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return bad()
	}
	listen, inside := s[:i], s[i+1:]
	c, err := strconv.ParseUint(inside, 10, 16)
	if err != nil || c == 0 {
		return bad()
	}
	if !strings.Contains(listen, ":") {
		listen = "127.0.0.1:" + listen
	}
	l, err := netip.ParseAddrPort(listen)
	if err != nil {
		return bad()
	}
	return Port{Listen: l, Container: uint16(c)}, nil
}

// Publish listens on the host and copies each connection to the container. It
// returns once the port is open. Rewriting addresses in the firewall would be
// faster, but it doesn't work for connections from the host to 127.0.0.1.
func Publish(p Port, container netip.Addr) (io.Closer, error) {
	l, err := net.Listen("tcp", p.Listen.String())
	if err != nil {
		return nil, err
	}
	target := netip.AddrPortFrom(container, p.Container).String()
	go func() {
		for {
			c, err := l.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil { // out of file descriptors, for example
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go forward(c.(*net.TCPConn), target)
		}
	}()
	return l, nil
}

func forward(client *net.TCPConn, target string) {
	defer client.Close()
	c, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		client.SetLinger(0) // answer with a reset, like a closed port
		return
	}
	server := c.(*net.TCPConn)
	defer server.Close()
	done := make(chan struct{})
	go func() {
		io.Copy(server, client)
		server.CloseWrite()
		close(done)
	}()
	io.Copy(client, server)
	client.CloseWrite()
	<-done
}
