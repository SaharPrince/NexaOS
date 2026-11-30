# NCE-007C1 — Fail-closed supervisor boundary

## Delivered

- Add the `nexa-sandbox-supervisor` crate to the Rust workspace.
- Validate stable application IDs and absolute `.exe` candidate paths.
- Centralize the mandatory isolation-control list.
- Make enforcement receipts and launch-permit construction private to the crate.
- Reject incomplete enforcement receipts.
- Add a Bubblewrap profile planner that builds a fixed argument vector (never a shell string) with mandatory user, mount, PID, IPC, network, and UTS isolation; a read-only runtime tree; a per-app writable state directory; a private temporary directory; and a cleared/minimal environment.
- Validate that the Bubblewrap binary, runtime tree, Wine binary, app store, app executable, and per-app state directory resolve to the expected filesystem roots.
- Keep the Linux backend unavailable so every launch remains blocked until the remaining controls are implemented and verified.

## Important execution boundary

The Bubblewrap planner is not an executable launcher and does not issue an enforcement receipt. It currently uses canonicalized paths for the planned read-only executable bind. Before any process can be launched, this must be replaced with an opened, descriptor-pinned executable passed through Bubblewrap's `--ro-bind-fd` interface, with safe descriptor inheritance and close-on-exec handling. The plan must also be executed only by a supervisor that can verify the resulting namespace and mount state.

Bubblewrap creates the namespace and mount view from the argument vector; it does not automatically provide NexaOS's complete policy. Its official documentation describes it as a low-level sandbox construction tool and cautions that security depends on the caller's configuration.

## Remaining enforcement gates

1. Replace the executable path bind with descriptor-pinned `--ro-bind-fd` handling and trusted app-store resolution.
2. Add a reviewed seccomp filter and pass it through Bubblewrap's seccomp-FD option before Wine starts.
3. Apply Landlock restrictions before the untrusted Windows program is started.
4. Apply per-app CPU, memory, process-count, and I/O limits through a trusted cgroup manager; verify that limits are active.
5. Close unintended inherited descriptors and supervise the complete process tree, including Wine helper processes.
6. Verify the actual namespace, mount, network, filesystem, seccomp, Landlock, and cgroup state before producing an enforcement receipt.
7. Test only benign purpose-built fixtures in disposable Linux VMs before considering Wine integration.

## Explicit limitations

This is still an implementation slice, not a completed security boundary. It does not execute Bubblewrap, spawn Wine, launch a Windows executable, pin the executable file descriptor, install Landlock or seccomp, apply cgroup limits, or supervise process trees. The desktop must remain preview-only. No unsandboxed fallback is allowed.
