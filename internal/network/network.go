// Package network connects a container to the host.
//
// Each container has a cable of its own to the host, a veth pair with two
// addresses. There is no bridge, so containers don't share a link on which one
// could claim the address of another.
package network

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// MaxSlot is the highest number a container can have.
	MaxSlot = 4000

	subnet    = "10.213.0.0/19" // two addresses for each slot
	prefix    = "cblk"          // of the host's interfaces
	peerName  = "eth0"
	forwardIP = "/proc/sys/net/ipv4/ip_forward"
)

// The firewall. Containers can open connections to the outside, but not to the
// host, to each other or to link-local addresses, where clouds serve the
// host's credentials. Nobody can open one to a container, which is also what
// separates the containers. Published ports come in through the host, see
// Publish.
const rules = `
add table inet cellblock
flush table inet cellblock
table inet cellblock {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "cblk*" ct state established,related accept
		iifname "cblk*" drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "cblk*" meta nfproto ipv6 drop
		iifname "cblk*" ip saddr != ` + subnet + ` drop
		iifname "cblk*" ip daddr 169.254.0.0/16 drop
		oifname "cblk*" ct state established,related accept
		oifname "cblk*" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr ` + subnet + ` oifname != "cblk*" masquerade
	}
}
`

// addrs returns the two ends of a container's link.
func addrs(slot int) (host, container netip.Prefix) {
	b := netip.MustParsePrefix(subnet).Addr().As4()
	n := 2 * slot
	b[2] += byte(n >> 8)
	b[3] = byte(n)
	a := netip.AddrFrom4(b)
	return netip.PrefixFrom(a, 31), netip.PrefixFrom(a.Next(), 31)
}

// Addr returns the address of the container with the given number.
func Addr(slot int) netip.Addr {
	_, c := addrs(slot)
	return c.Addr()
}

func hostName(slot int) string { return fmt.Sprint(prefix, slot) }

// Connect builds the host's side for a container whose first process is pid.
func Connect(slot, pid int) error {
	// The rules go first, so that there is no moment without them.
	if err := firewall(); err != nil {
		return err
	}
	name := hostName(slot)
	host, _ := addrs(slot)
	if err := addVeth(name, peerName, pid); err != nil {
		return err
	}
	if err := errors.Join(addAddr(name, host), up(name)); err != nil {
		del(name)
		return err
	}
	return nil
}

// Setup is the container's side. It runs in the network namespace of the
// container; connected says whether Connect was called for it.
func Setup(slot int, connected bool) error {
	if err := up("lo"); err != nil {
		return err
	}
	if !connected {
		return nil
	}
	host, container := addrs(slot)
	if err := addAddr(peerName, container); err != nil {
		return err
	}
	if err := up(peerName); err != nil {
		return err
	}
	return addDefaultRoute(host.Addr())
}

// Disconnect removes the link. The kernel does that by itself some time after
// the container ends, but the number may be needed again before.
func Disconnect(slot int) error {
	if err := del(hostName(slot)); err != nil && !errors.Is(err, unix.ENODEV) {
		return err
	}
	return nil
}

func firewall() error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("set up the firewall with nft: %w %s", err, bytes.TrimSpace(out))
	}
	if on, err := os.ReadFile(forwardIP); err != nil || bytes.TrimSpace(on)[0] != '1' {
		if err := os.WriteFile(forwardIP, []byte("1"), 0); err != nil {
			return err
		}
	}
	return passDocker()
}

// passDocker lets the traffic through where Docker is installed. Docker drops
// everything that is forwarded and isn't its own, and has a chain for
// exceptions. The rules above still apply.
func passDocker() error {
	if exec.Command("iptables", "-w", "-n", "-L", "DOCKER-USER").Run() != nil {
		return nil
	}
	for _, dir := range []string{"-i", "-o"} {
		rule := []string{"DOCKER-USER", dir, prefix + "+", "-j", "ACCEPT"}
		if exec.Command("iptables", append([]string{"-w", "-C"}, rule...)...).Run() == nil {
			continue
		}
		if out, err := exec.Command("iptables", append([]string{"-w", "-I"}, rule...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("iptables: %w %s", err, bytes.TrimSpace(out))
		}
	}
	return nil
}

// Nameservers returns the DNS servers of the host that a container can reach.
// A resolver on a loopback address is out of reach. For systemd-resolved, the
// common case, the real servers are in another file.
func Nameservers() []netip.Addr {
	for _, file := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		var list []netip.Addr
		for s := bufio.NewScanner(f); s.Scan(); {
			fields := strings.Fields(s.Text())
			if len(fields) < 2 || fields[0] != "nameserver" {
				continue
			}
			if a, err := netip.ParseAddr(fields[1]); err == nil && a.Is4() && !a.IsLoopback() {
				list = append(list, a)
			}
		}
		f.Close()
		if len(list) > 0 {
			return list
		}
	}
	return nil
}
