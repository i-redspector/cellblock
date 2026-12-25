package network

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// A small rtnetlink client, see rtnetlink(7). Each request is acknowledged by
// the kernel before the next one is sent.

const vethInfoPeer = 1 // VETH_INFO_PEER

var native = binary.NativeEndian

// attr encodes an attribute, padded to 4 bytes.
func attr(typ uint16, data ...[]byte) []byte {
	b := make([]byte, unix.SizeofRtAttr)
	for _, d := range data {
		b = append(b, d...)
	}
	native.PutUint16(b[0:], uint16(len(b)))
	native.PutUint16(b[2:], typ)
	for len(b)%unix.RTA_ALIGNTO != 0 {
		b = append(b, 0)
	}
	return b
}

func cstring(s string) []byte { return append([]byte(s), 0) }

func u32(v uint32) []byte { return native.AppendUint32(nil, v) }

// ifInfo encodes struct ifinfomsg.
func ifInfo(index int, flags, change uint32) []byte {
	b := make([]byte, unix.SizeofIfInfomsg)
	native.PutUint32(b[4:], uint32(index))
	native.PutUint32(b[8:], flags)
	native.PutUint32(b[12:], change)
	return b
}

// request sends one message and waits for the acknowledgement.
func request(typ, flags uint16, parts ...[]byte) error {
	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer unix.Close(s)

	msg := make([]byte, unix.SizeofNlMsghdr)
	for _, p := range parts {
		msg = append(msg, p...)
	}
	native.PutUint32(msg[0:], uint32(len(msg)))
	native.PutUint16(msg[4:], typ)
	native.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	if err := unix.Sendto(s, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return os.NewSyscallError("sendto", err)
	}
	buf := make([]byte, 8192)
	n, _, err := unix.Recvfrom(s, buf, 0)
	if err != nil {
		return os.NewSyscallError("recvfrom", err)
	}
	if n < unix.SizeofNlMsghdr+4 || native.Uint16(buf[4:]) != unix.NLMSG_ERROR {
		return fmt.Errorf("netlink: unexpected answer")
	}
	if code := int32(native.Uint32(buf[unix.SizeofNlMsghdr:])); code != 0 {
		return unix.Errno(-code)
	}
	return nil
}

// addVeth makes a pair of connected interfaces. The peer is created in the
// network namespace of the process pid and never shows up in this one.
func addVeth(name, peer string, pid int) error {
	err := request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL,
		ifInfo(0, 0, 0),
		attr(unix.IFLA_IFNAME, cstring(name)),
		attr(unix.IFLA_LINKINFO,
			attr(unix.IFLA_INFO_KIND, cstring("veth")),
			attr(unix.IFLA_INFO_DATA,
				attr(vethInfoPeer,
					ifInfo(0, 0, 0),
					attr(unix.IFLA_IFNAME, cstring(peer)),
					attr(unix.IFLA_NET_NS_PID, u32(uint32(pid)))))))
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	return nil
}

// index looks up an interface without the net package, which would want /sys.
func index(name string) (int, error) {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, os.NewSyscallError("socket", err)
	}
	defer unix.Close(s)
	req, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFINDEX, req); err != nil {
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}
	return int(req.Uint32()), nil
}

func up(name string) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	if err := request(unix.RTM_NEWLINK, 0, ifInfo(i, unix.IFF_UP, unix.IFF_UP)); err != nil {
		return fmt.Errorf("start %s: %w", name, err)
	}
	return nil
}

func del(name string) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	if err := request(unix.RTM_DELLINK, 0, ifInfo(i, 0, 0)); err != nil {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

func addAddr(name string, p netip.Prefix) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	msg := make([]byte, unix.SizeofIfAddrmsg)
	msg[0] = unix.AF_INET
	msg[1] = uint8(p.Bits())
	native.PutUint32(msg[4:], uint32(i))
	ip := p.Addr().AsSlice()
	err = request(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL,
		msg, attr(unix.IFA_LOCAL, ip), attr(unix.IFA_ADDRESS, ip))
	if err != nil {
		return fmt.Errorf("give %s to %s: %w", p, name, err)
	}
	return nil
}

func addDefaultRoute(gateway netip.Addr) error {
	msg := make([]byte, unix.SizeofRtMsg)
	msg[0] = unix.AF_INET
	msg[4] = unix.RT_TABLE_MAIN
	msg[5] = unix.RTPROT_BOOT
	msg[6] = unix.RT_SCOPE_UNIVERSE
	msg[7] = unix.RTN_UNICAST
	err := request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL,
		msg, attr(unix.RTA_GATEWAY, gateway.AsSlice()))
	if err != nil {
		return fmt.Errorf("default route: %w", err)
	}
	return nil
}
