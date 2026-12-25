# cellblock

A small container runtime for Linux, in Go. It pulls an image from a registry
and runs a program from it in isolation, like `docker run`, but without a
daemon.

    $ sudo cellblock run alpine ps
    PID   USER     TIME  COMMAND
        1 root      0:00 ps

It makes the system calls itself and doesn't use runc or containerd. The point
is to see how containers work, so don't rely on it to lock up code that you
don't trust. What is missing for that is listed below.

## Try it

You need Linux 5.19 or newer, Go 1.26 or newer to build it, and `nft` for the
network.

    go build ./cmd/cellblock
    sudo ./cellblock run alpine
    sudo ./cellblock run -p 8080:80 nginx:alpine
    sudo ./cellblock run -memory 256m -cpus 0.5 -v "$PWD:/src:ro" python:3-alpine python /src/script.py

`cellblock run -h` lists the flags. The other commands are `pull`, `images`,
`rmi` and `ps`. A container is deleted when its program ends. What should stay
goes into a volume, where only root in the container can write.

It also works without root, but then the container has only one user, no network
and no limits:

    ./cellblock run alpine id

Ubuntu 24.04 blocks this until you allow it with
`sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`.

## What it does

- Images from Docker Hub, ghcr.io and other registries that need no login. Each
  download is compared with its digest before it is used.
- Layers are shared between containers with overlayfs.
- New user, mount, process, network, IPC, UTS and cgroup namespaces. Root in a
  container is a user without rights on the host, and each container gets its
  own range of 65536 user ids.
- 10 capabilities instead of Docker's 14, `no_new_privs`, and a seccomp filter
  that allows a list of system calls.
- Limits for memory, processors and processes with cgroup v2. If a limit can't
  be set, the container doesn't start.
- Containers reach the internet, but not the host, each other or the metadata
  service of a cloud. Published ports listen on 127.0.0.1 unless you name
  another address.

## What it doesn't

As a sandbox:

- The container uses the kernel of the host. A bug in a system call that the
  filter allows can be a way out. A virtual machine is safer.
- There is no AppArmor, SELinux or Landlock policy as a second line.
- Nobody has audited the code or the filter.
- Without flags there is no limit for memory and processors, and there is none
  at all for disk space.
- In a volume that isn't `:ro`, root in the container has the rights of the
  directory's owner there. It could leave a setuid program for others to run.
- Containers can reach other machines in your local network.
- `/proc` still shows some facts about the host, such as its memory and
  processors.
- Without root, whoever gets out of the container has all the rights of your
  user.
- Signatures of images are not checked.

As a tool:

- `exec`, running in the background, building images, logins, layers in zstd,
  IPv6 and UDP ports
- `sudo` and `ping` in a container: setuid programs get no extra rights, and
  raw sockets need `-cap-add NET_RAW`

## Tests

    go test ./...
    sudo go test ./...

Without root, most of the tests with containers are skipped. As root they need
`ip`, `nft` and `nsenter`.

`test/` starts real containers with a program that tries to get out: through
`/proc`, `..`, `chroot`, inherited descriptors, symlinks in the image, forbidden
system calls and the network. `internal/image` does the same with layers that
want to write outside of their directory, and has a fuzz test for it:
`go test -fuzz FuzzUnpack ./internal/image`.

They pass on Linux 6.8 and 6.18, and on GitHub's machines with x86-64 and arm64.

## Speed

Time for `run alpine true` with the image already there, average of 40 runs
(15 for Docker) on a virtual machine with 4 processors and Linux 6.18:

| | cellblock | Docker 29.10 |
|---|---|---|
| with network | 71 to 74 ms | 314 ms |
| without network | 22 to 23 ms | 218 ms |

Docker does more in that time: it goes through a daemon and keeps logs and a
record of each container.

[DESIGN.md](DESIGN.md) explains how it works and why.

## License

MIT
