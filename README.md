<div align="center">
  <img src="assets/go-microvm.png" alt="go-microvm mascot" width="250" />

  <h1>go-microvm</h1>

  <p><strong>Run OCI container images as microVMs with libkrun.</strong></p>

  <p>
    <a href="https://github.com/stacklok/go-microvm/actions/workflows/ci.yaml"><img src="https://github.com/stacklok/go-microvm/actions/workflows/ci.yaml/badge.svg" alt="CI status" /></a>
    <a href="https://pkg.go.dev/github.com/stacklok/go-microvm"><img src="https://pkg.go.dev/badge/github.com/stacklok/go-microvm.svg" alt="Go Reference" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <a href="https://goreportcard.com/report/github.com/stacklok/go-microvm"><img src="https://goreportcard.com/badge/github.com/stacklok/go-microvm" alt="Go Report Card" /></a>
  </p>

  <p>
    <a href="#quick-start">Quick Start</a> &middot;
    <a href="#architecture">Architecture</a> &middot;
    <a href="docs/ARCHITECTURE.md">Docs</a> &middot;
    <a href="docs/RELEASE_NOTES.md">Release Notes</a> &middot;
    <a href="#contributing">Contributing</a> &middot;
    <a href="#license">License</a>
  </p>
</div>

> [!WARNING]
> **Experimental** -- go-microvm is under active development. APIs, configuration
> formats, and behavior may change without notice between releases. It is not
> yet recommended for production use.

---

go-microvm is a Go library and runner binary that turns any OCI container image
into a lightweight virtual machine. It pulls the image, flattens its layers
into a rootfs, configures in-process networking, and boots the result using
[libkrun](https://github.com/libkrun/libkrun) -- all in a single function
call.

You would use go-microvm when you need stronger isolation than containers provide
but want to keep the OCI image workflow you already have. The library handles
image caching, preflight validation, port forwarding, virtio-fs mounts, and
process lifecycle so you can focus on what runs inside the VM.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Advanced Usage](#advanced-usage)
- [Package Overview](#package-overview)
- [Build](#build)
- [Architecture](#architecture)
- [Security Model](#security-model)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

## Prerequisites

go-microvm requires hardware virtualization support and a few system packages.

### Linux -- Fedora

```bash
# Install libkrun development headers
sudo dnf install libkrun-devel

# Ensure your user has KVM access
sudo usermod -aG kvm $USER
# Log out and back in for the group change to take effect
```

### Linux -- Ubuntu / Debian

libkrun is not yet packaged for Debian-based distributions. You must build it
from source:

```bash
# Install build dependencies
sudo apt install build-essential libssl-dev pkg-config python3 patchelf

# Clone and build libkrun
git clone https://github.com/libkrun/libkrun.git
cd libkrun
make
sudo make install
sudo ldconfig

# Ensure your user has KVM access
sudo usermod -aG kvm $USER
```

### macOS (Apple Silicon)

```bash
# Install libkrun via Homebrew
brew tap slp/krun
brew trust slp/krun
brew install libkrun libkrunfw

# Or build from source:
git clone https://github.com/libkrun/libkrun.git
cd libkrun
make
sudo make install
```

On macOS, Hypervisor.framework provides hardware virtualization and is available
on all supported Apple Silicon Macs. No `/dev/kvm` equivalent is needed.

### All Platforms -- Verify KVM Access (Linux)

```bash
# Check that /dev/kvm exists and is accessible
ls -la /dev/kvm

# If you get "permission denied", add your user to the kvm group:
sudo usermod -aG kvm $USER
# Then log out and log back in.

# Verify KVM modules are loaded
lsmod | grep kvm
# If empty, load them:
sudo modprobe kvm kvm_intel   # Intel CPUs
sudo modprobe kvm kvm_amd     # AMD CPUs
```

### Go Toolchain

go-microvm requires **Go 1.26** or later. The library packages (everything
except `krun` and `go-microvm-runner`) do not require CGO and compile with
`CGO_ENABLED=0`. The runner binary requires `CGO_ENABLED=1` and `libkrun-devel`.

## Quick Start

```go
package main

import (
    "context"
    "log"

    "github.com/stacklok/go-microvm"
)

func main() {
    ctx := context.Background()

    vm, err := microvm.Run(ctx, "alpine:latest",
        microvm.WithPorts(microvm.PortForward{Host: 8080, Guest: 80}),
    )
    if err != nil {
        log.Fatal(err)
    }
    defer vm.Stop(ctx)

    info, _ := vm.Status(ctx)
    log.Printf("VM %s running (id %s)", info.Name, info.ID)

    // The VM is now serving on localhost:8080.
    // Block until interrupted, or integrate with your own lifecycle.
    select {}
}
```

`microvm.Run` executes the full pipeline: preflight checks, OCI image pull,
layer extraction, rootfs caching, networking setup, subprocess spawn, and
post-boot hooks. It returns a `*VM` handle that you use to query status, stop,
or remove the VM.

Virtio-fs ownership overrides preserve host ownership and mode. Mounts with
`OverrideUID` are prepared before startup, including read-only exports. Startup
uses bounded best-effort reporting by default: recoverable entry failures produce
one warning for the incomplete mount while safe descendants, siblings, later
mounts, and VM startup continue. Set `StrictOwnershipPreparation: true` on a
mount to fail startup before networking. The public
`virtiofs.PrepareOwnership` API is always strict and supports targeted updates
after startup. Both policies use the same descriptor-relative, symlink-confined
filesystem operations. New or changed xattrs still require host permission; no
path implicitly changes mode or ownership. See
[macOS support](docs/MACOS.md#virtio-fs-shared-directory-ownership) and
[release notes](docs/RELEASE_NOTES.md).
Mounts with `SimplifiedOwnership` (macOS hosts only) instead present every
file as owned by the requesting guest process without startup ownership
preparation ([details](docs/MACOS.md#simplified-ownership-semantics)).
A non-zero `DAXWindowSize` gives a mount a DAX shared memory window of that
many bytes. A guest that mounts the share with `-o dax=always` maps file pages
from the host directly instead of copying them through FUSE requests, so a
guest and a host process mapping the same file share memory. The guest decides
whether to use DAX; go-microvm's guest init does not pass `dax=always`.

## Advanced Usage

For appliance-style deployments, go-microvm exposes hooks and overrides at every
stage of the pipeline:

```go
package main

import (
    "context"
    "os"
    "path/filepath"

    "github.com/stacklok/go-microvm"
    "github.com/stacklok/go-microvm/hypervisor/libkrun"
    "github.com/stacklok/go-microvm/image"
    "github.com/stacklok/go-microvm/preflight"
    "github.com/stacklok/go-microvm/ssh"
)

func main() {
    ctx := context.Background()

    vm, err := microvm.Run(ctx, "my-appliance:latest",
        // Name the VM (defaults to "go-microvm").
        microvm.WithName("my-appliance"),

        // Configure VM resources.
        // vCPUs default to 1, memory defaults to 512 MiB.
        // Stock libkrunfw caps vCPUs at 8.
        microvm.WithCPUs(4),
        microvm.WithMemory(2048),

        // Port forwards from host to guest.
        microvm.WithPorts(
            microvm.PortForward{Host: 443, Guest: 443},
            microvm.PortForward{Host: 2222, Guest: 22},
        ),

        // Replace the OCI ENTRYPOINT/CMD with a custom init script.
        // The command is written into /.krun_config.json and executed
        // by libkrun's built-in init process (PID 1).
        microvm.WithInitOverride("/sbin/my-init"),

        // Inject files into the rootfs before boot.
        // Hooks run after image extraction but before .krun_config.json
        // is written, so they can modify anything in the filesystem.
        microvm.WithRootFSHook(func(rootfs string, cfg *image.OCIConfig) error {
            return os.WriteFile(
                filepath.Join(rootfs, "etc", "my-app.conf"),
                []byte("key=value\n"), 0o644,
            )
        }),

        // Run setup after the VM process is alive.
        // Common use: wait for SSH, push configuration, run health checks.
        microvm.WithPostBoot(func(ctx context.Context, vm *microvm.VM) error {
            keyPath := filepath.Join(vm.DataDir(), "id_ecdsa")
            sshClient := ssh.NewClient("127.0.0.1", 2222, "root", keyPath)
            return sshClient.WaitForReady(ctx)
        }),

        // Mount a host directory into the guest via virtio-fs. ReadOnly
        // requests both host-side libkrun enforcement and a guest MS_RDONLY mount.
        microvm.WithVirtioFS(microvm.VirtioFSMount{
            Tag: "shared", HostPath: "/srv/data", ReadOnly: true,
        }),

        // Use a custom data directory for state, caches, and logs.
        // Defaults to ~/.config/go-microvm or $GO_MICROVM_DATA_DIR.
        microvm.WithDataDir("/var/lib/my-appliance"),

        // Configure the libkrun backend with a specific runner binary
        // and library search path. These options are backend-specific.
        microvm.WithBackend(libkrun.NewBackend(
            libkrun.WithRunnerPath("/usr/local/bin/go-microvm-runner"),
            libkrun.WithLibDir("/opt/libs"),
        )),

        // Add custom preflight checks beyond the built-in defaults
        // (KVM access, disk space, system resources, port availability).
        microvm.WithPreflightChecks(
            preflight.PortCheck(443, 2222),
            preflight.Check{
                Name:        "connectivity",
                Description: "Verify registry is reachable",
                Run: func(ctx context.Context) error {
                    // Custom validation logic here.
                    return nil
                },
                Required: true,
            },
        ),

        // Provide a custom image cache location.
        microvm.WithImageCache(image.NewCache("/var/cache/go-microvm")),
    )
    if err != nil {
        panic(err)
    }
    defer vm.Stop(ctx)

    // VM lifecycle methods:
    //   vm.Stop(ctx)      -- SIGTERM, then SIGKILL after 30s
    //   vm.Status(ctx)    -- returns VMInfo{Name, Active, ID, Ports}
    //   vm.Remove(ctx)    -- stop + clean up
    //   vm.Name()         -- VM name
    //   vm.ID()           -- backend-specific identifier (e.g. PID string for libkrun)
    //   vm.DataDir()      -- data directory path
    //   vm.RootFSPath()   -- extracted rootfs path
    //   vm.Ports()        -- configured port forwards
}
```

### Complete Option Reference

| Option | Description | Default |
|--------|-------------|---------|
| `WithName(s)` | VM name for identification | `"go-microvm"` |
| `WithCPUs(n)` | Virtual CPUs (max 8 with stock libkrunfw, max 255 hard limit) | `1` |
| `WithMemory(mib)` | RAM in MiB | `512` |
| `WithPorts(...)` | TCP port forwards from host to guest | none |
| `WithInitOverride(cmd...)` | Replace OCI ENTRYPOINT/CMD | OCI config |
| `WithEnv(env...)` | Add or replace `KEY=VALUE` entries in the init environment (e.g. `KRUN_INIT_PID1=1` to run the workload as PID 1) | OCI config env |
| `WithRootFSPath(path)` | Use pre-built rootfs directory, skip OCI image pull | none |
| `WithRootFSShare(tag)` | Boot from an empty root and share the cached image rootfs read-only under `tag` instead of copying it; the guest init assembles the root | copy |
| `WithRootFSHook(...)` | Modify rootfs before boot | none |
| `WithPostBoot(...)` | Run logic after VM process starts | none |
| `WithNetProvider(p)` | Replace default runner-side networking with a custom provider | runner-side vnet |
| `WithFirewallRules(...)` | Firewall rules for frame-level packet filtering | none |
| `WithFirewallDefaultAction(action)` | Default firewall action when no rule matches | `Allow` |
| `WithPreflightChecker(c)` | Replace entire preflight checker | platform defaults |
| `WithPreflightChecks(...)` | Add custom pre-boot checks | KVM + resources |
| `WithVirtioFS(...)` | Host directory mounts via virtio-fs | none |
| `WithDisks(...)` | Host image files attached as virtio-blk devices (raw or qcow2, optional read-only) | none |
| `WithDataDir(p)` | State, cache, and log directory | `~/.config/go-microvm` |
| `WithCleanDataDir()` | Remove existing data dir contents before boot | disabled |
| `WithEgressPolicy(p)` | Restrict outbound traffic to allowed DNS hostnames | none |
| `WithImageCache(c)` | Custom image cache instance | `$dataDir/cache/` |
| `WithImageFetcher(f)` | Custom image fetcher for OCI retrieval | local-then-remote |
| `WithLogLevel(n)` | libkrun log verbosity (0=off, 1=error, ..., 5=trace) | `0` |
| `WithBackend(b)` | Hypervisor backend (e.g. `libkrun.NewBackend(...)`) | libkrun |

## Package Overview

| Package | CGO? | Description |
|---------|------|-------------|
| `microvm` (root) | No | Top-level API: `Run()`, `VM` type, functional options, hook types |
| `hypervisor` | No | `Backend` and `VMHandle` interfaces, `VMConfig`, `InitConfig` types |
| `hypervisor/libkrun` | No | libkrun backend: spawns go-microvm-runner subprocess, `WithRunnerPath`/`WithLibDir`/`WithSpawner` |
| `image` | No | OCI image pull via `ImageFetcher`, layer flattening, rootfs extraction |
| `image/disk` | No | Disk image download with decompression (gzip/bzip2/xz) |
| `krun` | **Yes** | CGO bindings to libkrun C API (context, VM config, `StartEnter`) |
| `hooks` | No | RootFS hook factories: `InjectAuthorizedKeys`, `InjectFile`, `InjectBinary`, `InjectEnvFile` |
| `extract` | No | Binary bundle caching with SHA-256 versioning and cross-process locking |
| `guest/*` | No | Guest-side boot orchestration, hardening, SSH server (Linux-only, `//go:build linux`) |
| `net` | No | `Provider` interface and `Config`/`PortForward` types |
| `net/firewall` | No | Frame-level packet filtering with stateful connection tracking |
| `net/egress` | No | DNS-based egress policy: intercepts DNS, creates dynamic firewall rules |
| `net/hosted` | No | Hosted `net.Provider` running VirtualNetwork in caller's process with HTTP services |
| `net/topology` | No | Shared network topology constants (subnet, gateway, IPs, MTU) |
| `preflight` | No | `Checker` interface, `Check` struct, built-in KVM/HVF and port checks |
| `runner` | No | `Spawner` / `ProcessHandle` interfaces for managing the go-microvm-runner subprocess |
| `runner/cmd/go-microvm-runner` | **Yes** | The runner binary (calls `krun.StartEnter`, never returns) |
| `ssh` | No | ECDSA key generation and SSH client for guest communication |
| `state` | No | flock-based state persistence with atomic JSON writes |
| `rootfs` | No | Rootfs cloning with reflink (copy-on-write) support |
| `virtiofs` | No | Strict, symlink-confined `override_stat` ownership preparation for shared host trees |
| `internal/pathutil` | No | Path traversal validation for safe file operations |
| `internal/xattr` | No | Extended attribute helpers for `override_stat` ownership mapping |

Only `krun` and `runner/cmd/go-microvm-runner` require CGO and `libkrun-devel`.
All other packages are pure Go and can be imported and tested with
`CGO_ENABLED=0`.

## Build

go-microvm uses [Task](https://taskfile.dev/) as its build tool. Run
`task --list` for all available commands.

| Command | Description |
|---------|-------------|
| `task build-dev` | Build runner for development on Linux (requires system `libkrun-devel`, `CGO_ENABLED=1`) |
| `task build-dev-darwin` | Build runner on macOS (requires Homebrew libkrun, signs with entitlements) |
| `task build-runner` | Build runner + libs using builder container (no system libkrun needed) |
| `task fetch-runtime` | Download pre-built runtime from GitHub Release |
| `task fetch-firmware` | Download pre-built firmware from GitHub Release |
| `task test` | Run all tests with race detector (`go test -v -race ./...`) |
| `task test-coverage` | Run tests with coverage, generates `coverage.html` |
| `task lint` | Run `golangci-lint` |
| `task lint-fix` | Run linter and auto-fix issues |
| `task fmt` | Format code (`go fmt` + `goimports`) |
| `task tidy` | Run `go mod tidy` |
| `task verify` | Run fmt, lint, and test in sequence (CI pipeline) |
| `task version` | Print version, commit, and build date from git |
| `task clean` | Remove `bin/`, `dist/`, and coverage files |

### Testing Without CGO

The library packages do not require CGO and can be validated separately:

```bash
# Test pure-Go packages only (no libkrun needed)
CGO_ENABLED=0 go test $(go list ./... | grep -v krun | grep -v go-microvm-runner)

# Vet pure-Go packages
CGO_ENABLED=0 go vet $(go list ./... | grep -v krun | grep -v go-microvm-runner)
```

## Architecture

go-microvm uses a **two-process model**:

```
+---------------------------+         +---------------------------+
|     Your application      |         |     go-microvm-runner       |
|  (links go-microvm lib)   |  spawn  |  (CGO binary, links      |
|                           |-------->|   libkrun)                |
|  microvm.Run()           |  JSON   |                           |
|                           |  config |  1. Parse Config (argv[1])|
|  Pure Go, no CGO          |         |  2. krun.CreateContext()  |
|                           |         |  3. SetVMConfig, SetRoot  |
|  Monitors runner PID      |         |  4. AddNetUnixStream      |
|  In-process networking    |         |  5. krun_start_enter()    |
|  Runs hooks               |         |     (never returns)       |
+---------------------------+         +---------------------------+
         |                                      |
         |  SIGTERM / SIGKILL                    |  VM runs inside
         +------------------------------------->|  this process
```

1. **Your application** links the go-microvm library (pure Go, no CGO). It pulls
   the OCI image, configures networking, runs preflight checks, and spawns a
   subprocess.

2. **go-microvm-runner** is a small CGO binary that receives the VM configuration
   as JSON in `argv[1]`. It calls libkrun's C API to configure the VM context,
   then calls `krun_start_enter()` -- which **never returns** on success. The
   calling process becomes the VM supervisor until the guest shuts down.

This separation exists because `krun_start_enter()` takes over the process. If
it were called from your application directly, you would lose control of the
Go runtime.

### OCI-to-VM Pipeline

```
  Pull image (crane)
       |
  Flatten layers (mutate.Extract)
       |
  Extract to rootfs directory (with security checks)
       |
  Run rootfs hooks (optional, caller-provided)
       |
  Write /.krun_config.json
       |
  Start networking (in-process vnet)
       |
  Spawn go-microvm-runner subprocess
       |
  Runner calls krun_start_enter()
       |
  Run post-boot hooks (optional, caller-provided)
```

### Networking

```
+-------------------+     Unix socket      +-------------------+
|   Host machine    | (SOCK_STREAM, 4-byte |   Guest VM        |
|                   |  BE length-prefix)   |                   |
|  VirtualNetwork ------>  virtio-net  -------> eth0            |
|  (in-process)     |                      |  192.168.127.2    |
|  192.168.127.1    |                      |                   |
|                   |                      |  DHCP from        |
|  Port forwards:   |                      |  VirtualNetwork   |
|  localhost:8080 --|--------------------->|  gateway           |
|       -> guest:80 |                      |                   |
+-------------------+                      +-------------------+
```

By default, the runner creates an in-process VirtualNetwork (gvisor-tap-vsock)
providing a virtual network (192.168.127.0/24), DHCP, DNS, and TCP port
forwarding. For advanced use cases, `WithNetProvider()` moves the network stack
to the caller's process -- the `net/hosted` package provides a ready-made
provider that also supports HTTP services on the gateway IP. An optional
frame-level firewall with stateful connection tracking can be enabled via
`WithFirewallRules()`. See [docs/NETWORKING.md](docs/NETWORKING.md) for a
deep dive.

### Extension Points

- **`hypervisor.Backend`** -- pluggable hypervisor backend (default: libkrun)
- **`net.Provider`** -- replace default in-process networking
- **`preflight.Checker`** -- add custom pre-boot validations
- **`RootFSHook`** -- modify the rootfs before VM boot
- **`PostBootHook`** -- run logic after the VM process is confirmed alive
- **`WithInitOverride`** -- replace the OCI ENTRYPOINT/CMD entirely
- **`WithEgressPolicy`** -- restrict outbound traffic to allowed DNS hostnames

For a detailed architecture walkthrough, see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security Model

### Guest-VMM Trust Boundary

libkrun runs the guest and VMM in the same process and security context. The
microVM provides hardware-level isolation via KVM (Linux) or
Hypervisor.framework (macOS), but the VMM itself is not sandboxed from the
host process. This is the same model used by krunvm and crun+libkrun. Treat
the VM as a stronger isolation boundary than containers but weaker than a fully
sandboxed hypervisor like Firecracker.

### Tar Extraction Security

When extracting OCI image layers, go-microvm applies multiple defenses against
malicious tar archives:

- **Path traversal prevention**: `sanitizeTarPath` rejects absolute paths and
  paths containing `..` components that would resolve outside the rootfs.
- **Symlink traversal prevention**: `mkdirAllNoSymlink` creates directories one
  component at a time and refuses to follow symlinks when creating parent
  directories. `validateNoSymlinkLeaf` prevents writing through symlinks.
- **Hardlink boundary enforcement**: hard links are validated to ensure both
  source and target remain within the rootfs directory.
- **Decompression bomb limit**: extraction is capped at 30 GiB via an
  `io.LimitedReader` to prevent resource exhaustion.

### Process Identity Verification

When stopping a VM, the `runner.Process.IsAlive()` method sends signal 0 to the
PID to verify the process exists before sending SIGTERM. This prevents sending
signals to unrelated processes if the PID has been reused. The stop sequence
uses SIGTERM first, then falls back to SIGKILL after a 30-second timeout.

## Troubleshooting

### VM Fails to Start

```bash
# 1. Check KVM availability (Linux)
ls -la /dev/kvm
# If missing: sudo modprobe kvm kvm_intel  (or kvm_amd)
# If permission denied: sudo usermod -aG kvm $USER

# 2. Check console output for guest-side errors
cat ~/.config/go-microvm/console.log

# 3. Check runner stderr for host-side errors
cat ~/.config/go-microvm/vm.log

# 4. Verify the runner binary is available
which go-microvm-runner
# Or check next to your binary
```

### Image Pull Fails

```bash
# Check registry connectivity
crane manifest alpine:latest

# Check Docker/Podman auth for private registries
cat ~/.docker/config.json

# Try pulling manually to see detailed errors
crane pull alpine:latest /tmp/test.tar
```

### Port Conflicts

```bash
# Check which process is using a port
ss -tlnp | grep ':8080'

# Or use the go-microvm preflight check directly:
# microvm.WithPreflightChecks(preflight.PortCheck(8080))
```

### macOS-Specific Issues

- The runner binary must be code-signed with three entitlements (hypervisor,
  disable-library-validation, allow-dyld-environment-variables). The
  `task build-dev-darwin` command handles signing automatically.
- If using bundled libraries, set `DYLD_LIBRARY_PATH` (not `LD_LIBRARY_PATH`).
  The `libkrun.WithLibDir` backend option handles this for the runner subprocess.
- libkrun internally calls `dlopen` with versioned filenames (e.g.,
  `libkrunfw.5.dylib`). If you see "library not loaded" errors, ensure the
  versioned dylib names are present, not just unversioned symlinks.
- See [docs/MACOS.md](docs/MACOS.md) for details on filesystem permissions
  (virtiofs xattr), guest networking differences, and troubleshooting.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for
development setup, build commands, code conventions, and the workflow for
submitting changes.

## License

Apache 2.0 -- see [LICENSE](LICENSE).
