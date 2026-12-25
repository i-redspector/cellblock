# Design

## What happens in `cellblock run`

1. **Parent, before the start** (`container/run.go`): take the store's lock,
   reserve a slot, write `state.json`, create the cgroup.
2. **Start**: run a copy of cellblock in new namespaces and inside the cgroup.
3. **Parent, with the process there** (`prepare`): build the veth pair, prepare
   the mounts, send both over a socket.
4. **First process** (`container/init.go`): mount everything, `pivot_root`,
   set up its end of the network, send back the other ends of its stdin, stdout
   and stderr, give up privileges, load the filter, `execve` the command.
5. **Parent** (`supervise`): copy input and output, pass on signals, wait, clean
   up.

| Package | Content |
|---|---|
| `internal/image` | names, registry client, unpacking, the store on disk |
| `internal/container` | the steps above |
| `internal/seccomp` | the system call filter |
| `internal/cgroup` | limits |
| `internal/network` | veth, addresses, firewall, published ports |
| `internal/regtest` | a registry for tests |
| `test/` | tests with real containers, `test/probe` runs in them |

A Go program can't set itself up in new namespaces after a plain fork, because
it has many threads and fork copies only one. So the parent starts its own
executable again and `Reexec` in `main` notices that by the name in `argv[0]`.

Namespaces, capabilities and seccomp filters belong to a thread. The first
process does all of it on one locked thread, and `execve` from there ends the
others.

## User ids

Root in the container is not root on the host. If something else fails and a
program gets out, it is a user without rights there. So this is always on.

The slot number of a container decides its user ids, `0x70000000 + slot*65536`,
and its addresses. No two containers share a user id at the same time, so to each other they are
like two different users of the host.

The files of an image belong to users 0 to 65535 on disk. Changing the owner of
each file for each container would take a copy of the image. Instead the layers
go through mounts that map the ids (`mount_setattr` with `MOUNT_ATTR_IDMAP`).
Overlayfs accepts such layers since Linux 5.19.

A volume is mapped too, but only its owner: that user is root in the container.
Files that the container makes belong to the owner of the directory, not to some
high number.

Without root on the host, only the user's own id can be mapped. There
are setuid helpers for more, but they need a setup in `/etc/subuid`.

## Mounts

An image may contain a symlink `/data` that points to `/etc`, and the user may
ask for a volume at `/data`. If the runtime mounts the volume while it still sees
the host's files, it can end up on the host. runc had several bugs of this kind.

So there are two phases. While the host's files are visible, all mounts are made
but not attached to a path; they are only descriptors (`open_tree`, `fsopen`,
`fsmount`). Then `pivot_root` and unmounting the old root make the host's files
disappear. After that the mounts are attached, and any symlink ends inside of the
container. `/proc`, `/sys` and `/dev` may not be symlinks at all.

The overlay is mounted by the first process, in its own user namespace, with the
option `userxattr`. This way root and rootless containers take the same path.
Deleted files are character devices 0:0 in a layer, and directories that hide
what is below have the attribute `user.overlay.opaque`.

## Unpacking

A layer is a tar archive from the internet and may have names like `../../etc/x`
or go through a symlink that it made before. Checking the paths as strings is
easy to get wrong. Here the kernel looks up each path with `openat2` and
`RESOLVE_IN_ROOT`, which treats the directory of the layer as the root for `..`
and for absolute symlinks. All further calls use the descriptor of the parent
directory and don't follow the last part.

A layer is downloaded completely and compared with its digest before gzip or tar
see the first byte. The digest of the unpacked archive is checked as well,
because the image's config names that one.

## Privileges

The order at the end of `init.go` matters:

- The bounding set can only be reduced while the process still has
  `CAP_SETPCAP`, so that comes before changing the user.
- Changing the user clears the signal that the process gets when its parent dies.
  It is set again, and then the process waits for a word from the parent, which
  proves that the parent was still alive.
- The filter comes last, because it forbids calls that the steps before need.

cellblock starts from a copy of itself in memory that is sealed against writes.
Otherwise a rootless container, which has the same user id as the file, might
overwrite it through `/proc/self/exe` (CVE-2019-5736 in runc).

The container never gets a descriptor of the host. Its first process creates the
pipes or the terminal and gives the other ends to the parent. With the terminal
of the host, a program could push characters into the shell outside.

## The filter

The lists are in `seccomp/syscalls.go`. Three details:

- Calls that are not on any list fail with `ENOSYS`. When a C library uses a new
  call, it takes that for an old kernel and falls back. With `EPERM` it would give
  up. `clone3` has to go this way: its flags are in memory, where a filter can't
  see whether it asks for a new namespace. `clone` has them in a register.
- Arguments are compared by their lower 32 bits if the kernel ignores the rest.
  Comparing all 64 lets `TIOCSTI | 1<<32` pass, which was a bug in Flatpak
  (CVE-2019-10063).
- The numbers are looked up in a binary tree, because the filter runs on each
  call. It has 200 instructions on x86-64. A test runs the filter in a small
  interpreter for all numbers up to 2000 and compares it with the lists.

## Network

Docker connects containers with a bridge. Then they share an Ethernet segment, and
one with raw sockets can claim the address of another. Here each container has a
link of its own with a /31 network, and the host routes. A single firewall rule
that drops new connections to containers also separates them from each other.

Published ports are a small proxy in the parent, which runs anyway. Rewriting
addresses in the firewall is faster and keeps the address of the client, but
needs extra tricks for connections from the host to 127.0.0.1.

Docker sets the policy for forwarded packets to drop. If its chain `DOCKER-USER`
exists, cellblock adds an exception for its own interfaces there.

## Cleaning up

There is no daemon, so nobody notices when a parent is killed. The kernel then
kills the container (`PR_SET_PDEATHSIG`). The directory, the cgroup and the link
stay. Each parent holds a lock on a file in the directory of its container, and
the kernel releases it when the process ends. The next `run`, `ps` or `rmi`
finds the lock free and removes the rest.

A program can turn off that signal for itself. In that case the clean-up kills
it through its cgroup (`cgroup.kill`), except in rootless containers, which have
none.

## Bugs that the tests found

- The first process could fail and exit while the parent was writing to it. The
  parent then reported a broken pipe instead of the reason. It happened in about
  half of the runs with a command that doesn't exist.
- One of the firewall rules did nothing. Leaving out each protection in turn
  showed which test fails without it, and for that rule none did. It is gone now.

## Possible next steps

`exec`: joining a user namespace needs a process with a single thread, which Go
programs don't have, so it takes a helper that forks early. A network without
root, with a TCP/IP stack in user space. A Landlock rule set as a second line.
