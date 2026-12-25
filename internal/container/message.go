package container

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// setup is what the parent tells the first process of the container. The
// descriptors of the mounts travel with it, in the order layers, writable
// layer, volumes. A rootless parent can't make mounts and leaves the
// descriptors out; then the first process opens the paths.
type setup struct {
	Rootless bool
	Layers   []string // the topmost first
	Writable string   // directory with "upper" and "work"
	Volumes  []Volume

	Args     []string
	Env      []string
	Dir      string
	User     string
	Hostname string
	Caps     CapSet
	ReadOnly bool
	TTY      bool

	Slot        int
	Connected   bool
	Nameservers []string
}

// reply is what the first process says. The descriptors of the parent's side
// of stdin, stdout and stderr, or of the terminal, come with the first reply.
// If the command starts, the socket is closed without a second one.
type reply struct {
	Error string
	Code  int // exit status to use for the error
}

const maxMessage = 16 << 20

// send writes a value as JSON after its length, with descriptors attached.
func send(sock int, v any, fds ...int) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(binary.NativeEndian.AppendUint32(nil, uint32(len(b))), b...)
	var rights []byte
	if len(fds) > 0 {
		rights = unix.UnixRights(fds...)
	}
	for len(b) > 0 {
		n, err := unix.SendmsgN(sock, b, rights, nil, unix.MSG_NOSIGNAL)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return os.NewSyscallError("sendmsg", err)
		}
		b, rights = b[n:], nil
	}
	return nil
}

// receive reads what send wrote. It returns io.EOF if the other side has
// closed the socket.
func receive(sock int, v any) (fds []int, err error) {
	defer func() {
		if err != nil {
			closeAll(fds)
			fds = nil
		}
	}()
	read := func(b []byte) error {
		for len(b) > 0 {
			oob := make([]byte, unix.CmsgSpace(4*maxDescriptors))
			n, oobn, flags, _, err := unix.Recvmsg(sock, b, oob, unix.MSG_CMSG_CLOEXEC)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return os.NewSyscallError("recvmsg", err)
			}
			if n == 0 {
				return io.EOF
			}
			b = b[n:]
			msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				return err
			}
			for _, m := range msgs {
				got, err := unix.ParseUnixRights(&m)
				if err != nil {
					return err
				}
				fds = append(fds, got...)
			}
			if flags&unix.MSG_CTRUNC != 0 {
				return errors.New("descriptors were lost, is the limit of open files too low?")
			}
		}
		return nil
	}
	var size [4]byte
	if err := read(size[:]); err != nil {
		return fds, err
	}
	n := binary.NativeEndian.Uint32(size[:])
	if n > maxMessage {
		return fds, fmt.Errorf("message of %d bytes", n)
	}
	b := make([]byte, n)
	if err := read(b); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return fds, err
	}
	return fds, json.Unmarshal(b, v)
}

// maxDescriptors is the kernel's limit for one message, SCM_MAX_FD.
const maxDescriptors = 253

func closeAll(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}
