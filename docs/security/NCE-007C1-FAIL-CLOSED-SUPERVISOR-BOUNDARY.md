# NCE-007C1 — Fail-closed supervisor boundary

## Delivered

- Add the `nexa-sandbox-supervisor` crate to the Rust workspace.
- Validate stable application IDs and absolute `.exe` candidate paths.
- Centralize the mandatory isolation-control list and prevent fabricated enforcement receipts.
- Add a Bubblewrap profile planner using a fixed argument vector (never a shell string) with mandatory user/PID/IPC/network/UTS isolation, a read-only runtime tree, a per-app writable state directory, private temporary storage, and a cleared minimal environment.
- Pin the selected executable by opening it and bind its file descriptor read-only with Bubblewrap's `--ro-bind-fd` option. The plan retains the open file so the inode remains pinned.
- Validate that the executable is inside the managed app store, the Wine binary is inside the runtime tree, the Bubblewrap/Wine binaries are executable, and the per-app state directory has no group/other permissions.
- Include Bubblewrap in the live image and require it in desktop CI; the QEMU smoke test checks that the installed binary runs.

## Execution boundary

The profile is still a plan, not a runnable launcher or enforcement receipt. The file descriptor is opened close to validation and retained, but no process is spawned. A future spawner must deliberately pass the descriptor through exec to Bubblewrap (Rust opens it close-on-exec by default), then verify the actual mount and namespace state. It must not simply call `Command::spawn` with the current plan.

## Remaining enforcement gates

1. Implement a reviewed seccomp filter and pass it through Bubblewrap's seccomp-FD interface before Wine starts.
2. Apply Landlock filesystem restrictions before the untrusted Windows program starts.
3. Apply and verify per-app CPU, memory, process-count, and I/O limits through a trusted cgroup manager.
4. Close unintended inherited descriptors and supervise the complete process tree, including Wine helper processes.
5. Verify the actual namespaces, mounts, network isolation, seccomp, Landlock, and cgroup state before producing an enforcement receipt.
6. Add a secure GUI/audio integration path (do not expose the host X11 socket or broad desktop session credentials directly).
7. Test benign purpose-built fixtures in disposable Linux VMs before considering Wine integration.

## Explicit limitations

This is not a completed security boundary. It does not execute Bubblewrap, spawn Wine, launch a Windows executable, install Landlock or seccomp, apply cgroup limits, or supervise process trees. The current Linux launch backend remains unavailable; all launches stay blocked. The desktop remains preview-only. No unsandboxed fallback is allowed.
