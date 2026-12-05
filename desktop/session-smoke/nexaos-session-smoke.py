#!/usr/bin/env python3
"""CI-only interactive LXQt session smoke test.

This module is staged into the live image only when NEXAOS_SESSION_SMOKE=1.
It exercises the real desktop session and NexaOS Qt dialogs, then reports a
small, non-sensitive result over a dedicated QEMU virtio-serial port.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

DIAGNOSTIC_LOG = Path("/tmp/nexaos-session-smoke.log")
PROBE_FAILURES: dict[str, str] = {}


def diagnostic(message: str) -> None:
    """Write bounded CI-only startup diagnostics without recording secrets."""
    try:
        with DIAGNOSTIC_LOG.open("a", encoding="utf-8") as stream:
            stream.write(message[:1000] + "\n")
            stream.flush()
    except OSError:
        pass


def safe_probe_output(output: str) -> str:
    """Reduce subprocess diagnostics to a bounded, single-line CI-safe summary."""
    normalized = " ".join(output.split())
    return re.sub(r"[^A-Za-z0-9_.:/=+ -]", "_", normalized)[:512]


REPORT_DEVICE = Path("/dev/virtio-ports/org.nexaos.session-smoke")
REQUIRED_CHECKS = (
    "x11_display",
    "dbus_session_bus",
    "lxqt_session",
    "lxqt_panel",
    "welcome_window",
    "welcome_controls",
    "qt_keyboard_activation",
    "task_manager_sampling",
    "qt_mouse_activation",
    "file_browser_dialog",
    "bubblewrap_binary",
    "bubblewrap_security_options",
    "bubblewrap_sandbox_mounts",
    "landlock_seccomp_helper_self_test",
    "systemd_scope_fd_handoff",
    "supervisor_helper_lifecycle",
)


def send_report(report: dict) -> None:
    """Send one bounded final JSON line to the host-owned QEMU test socket."""
    report["kind"] = "final"
    if not REPORT_DEVICE.exists():
        raise FileNotFoundError("QEMU session-smoke virtio port is unavailable")
    payload = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > 8192:
        raise ValueError("session-smoke report exceeded its size limit")
    descriptor = os.open(REPORT_DEVICE, os.O_WRONLY)
    try:
        written = os.write(descriptor, payload)
        if written != len(payload):
            raise OSError("session-smoke report was not fully written")
    finally:
        os.close(descriptor)
    # The launcher uses this local marker to avoid sending a duplicate fallback
    # report if the guest test has already completed its authoritative write.
    Path("/tmp/nexaos-session-smoke-report-sent").write_text("sent\\n", encoding="ascii")


diagnostic("session-smoke launcher entered Python")
try:
    from PyQt6.QtCore import Qt, QTimer
    from PyQt6.QtTest import QTest
    from PyQt6.QtWidgets import QApplication, QPushButton
    from nexaos_welcome import NexaWelcome
    from nexaos_task_manager import NexaTaskManager
except Exception as error:
    # Report import failures before optional GUI dependencies can prevent
    # the main smoke-test routine from starting. Do not send exception text,
    # paths, environment values, or tracebacks to the host.
    diagnostic("session-smoke import failure: " + type(error).__name__)
    failed_report = {
        "schema_version": 1,
        "status": "failed",
        "checks": {name: False for name in REQUIRED_CHECKS},
        "failures": ["startup_import_error:" + type(error).__name__],
    }
    try:
        send_report(failed_report)
    except Exception as report_error:
        diagnostic("unable to transmit import-failure report: " + type(report_error).__name__)
    raise


def bubblewrap_available() -> bool:
    """Verify the packaged Bubblewrap binary is present and runnable."""
    binary = shutil.which("bwrap")
    if binary is None:
        diagnostic("Bubblewrap binary is missing")
        return False
    try:
        result = subprocess.run(
            [binary, "--version"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as error:
        diagnostic("Bubblewrap version probe failed: " + type(error).__name__)
        return False
    version = (result.stdout or result.stderr).strip()
    if not version.startswith("bubblewrap "):
        diagnostic("Bubblewrap returned an unexpected version response")
        return False
    diagnostic("Bubblewrap runtime available: " + version[:80])
    return True


def bubblewrap_security_options_available() -> bool:
    """Require descriptor-based executable binding and seccomp-FD support."""
    binary = shutil.which("bwrap")
    if binary is None:
        return False
    try:
        result = subprocess.run(
            [binary, "--help"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as error:
        diagnostic("Bubblewrap capability probe failed: " + type(error).__name__)
        return False
    help_text = (result.stdout or "") + (result.stderr or "")
    required_options = ("--ro-bind-fd", "--seccomp")
    if not all(option in help_text for option in required_options):
        diagnostic("Bubblewrap is missing a required descriptor-binding or seccomp option")
        return False
    return True

def bubblewrap_sandbox_mounts_available() -> bool:
    """Exercise real namespaces, read-only mounts, and private writable state."""
    binary = shutil.which("bwrap")
    python = shutil.which("python3")
    if not binary or not python:
        diagnostic("Bubblewrap integration probe is missing a required executable")
        return False

    expected = b"NEXAOS_BWRAP_PINNED_READ_ONLY_FIXTURE"
    child_probe = r"""
import os
import sys

expected = sys.argv[1].encode("ascii")
state_dir = sys.argv[2]
namespace_specs = sys.argv[3].split(",")

def fail(code, label):
    print(f"NEXAOS_BWRAP_FAILURE:{code}:{label}", file=sys.stderr, flush=True)
    raise SystemExit(code)

with open("/etc/hostname", "rb") as source:
    if source.read() != expected:
        fail(61, "pinned_read_mismatch")

try:
    with open("/etc/hostname", "ab") as target:
        target.write(b"must-not-write")
except OSError:
    pass
else:
    fail(62, "read_only_mount_writable")

state_path = os.path.join(state_dir, "state-probe")
with open(state_path, "wb") as state:
    state.write(b"private-state-writable")
with open(state_path, "rb") as state:
    if state.read() != b"private-state-writable":
        fail(63, "private_state_write_mismatch")

for entry in namespace_specs:
    namespace_name, expected_inode = entry.split(":", 1)
    actual_inode = os.stat("/proc/self/ns/" + namespace_name).st_ino
    if actual_inode == int(expected_inode):
        fail(65, "namespace_not_isolated")

expected_environment = {
    "HOME": "/tmp/nexa-bwrap-probe/state",
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "PWD": "/tmp/nexa-bwrap-probe",
}
if os.getcwd() != expected_environment["PWD"]:
    fail(67, "working_directory_mismatch")

if os.environ != expected_environment:
    # Report variable names only, never values. PWD is explicitly permitted
    # and pinned to the sandbox working directory; all other ambient variables
    # remain rejected.
    unexpected = sorted(set(os.environ) - set(expected_environment))
    missing = sorted(set(expected_environment) - set(os.environ))
    mismatched = sorted(
        name for name in set(os.environ) & set(expected_environment)
        if os.environ[name] != expected_environment[name]
    )
    details = []
    if unexpected:
        details.append("unexpected=" + ",".join(unexpected))
    if missing:
        details.append("missing=" + ",".join(missing))
    if mismatched:
        details.append("value_mismatch=" + ",".join(mismatched))
    fail(66, "environment_not_minimal:" + ";".join(details))

print("NEXAOS_BWRAP_FD_NAMESPACE_OK")
"""

    try:
        with tempfile.TemporaryDirectory(prefix="nexa-bwrap-probe-") as temporary:
            root = Path(temporary)
            source_path = root / "read-only-source"
            source_path.write_bytes(expected)
            state_path = root / "private-state"
            state_path.mkdir(mode=0o700)
            source_fd = os.open(source_path, os.O_RDONLY | os.O_CLOEXEC)
            state_fd = os.open(
                state_path,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
            )
            try:
                namespace_specs = ",".join(
                    f"{name}:{os.stat('/proc/self/ns/' + name).st_ino}"
                    for name in ("user", "pid", "ipc", "net", "uts")
                )
                command = [
                    binary,
                    "--die-with-parent",
                    "--new-session",
                    "--unshare-user",
                    "--unshare-pid",
                    "--unshare-ipc",
                    "--unshare-net",
                    "--unshare-uts",
                    "--ro-bind",
                    "/",
                    "/",
                    "--proc",
                    "/proc",
                    "--dev",
                    "/dev",
                    "--tmpfs",
                    "/tmp",
                    "--dir",
                    "/tmp/nexa-bwrap-probe",
                    "--dir",
                    "/tmp/nexa-bwrap-probe/state",
                    "--ro-bind-fd",
                    str(source_fd),
                    "/etc/hostname",
                    "--bind-fd",
                    str(state_fd),
                    "/tmp/nexa-bwrap-probe/state",
                    "--chdir",
                    "/tmp/nexa-bwrap-probe",
                    "--clearenv",
                    "--setenv",
                    "HOME",
                    "/tmp/nexa-bwrap-probe/state",
                    "--setenv",
                    "PATH",
                    "/usr/bin:/bin",
                    "--setenv",
                    "LANG",
                    "C.UTF-8",
                    "--setenv",
                    "PWD",
                    "/tmp/nexa-bwrap-probe",
                    "--",
                    python,
                    "-c",
                    child_probe,
                    expected.decode("ascii"),
                    "/tmp/nexa-bwrap-probe/state",
                    namespace_specs,
                ]
                result = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    pass_fds=(source_fd, state_fd),
                    env={
                        "PATH": "/usr/bin:/bin",
                        "LANG": "C.UTF-8",
                    },
                )
            finally:
                os.close(source_fd)
                os.close(state_fd)

        if (
            result.returncode != 0
            or result.stdout.strip() != "NEXAOS_BWRAP_FD_NAMESPACE_OK"
        ):
            marker = next(
                (line.strip() for line in (result.stderr or "").splitlines()
                 if line.startswith("NEXAOS_BWRAP_FAILURE:")),
                None,
            )
            detail = marker or f"exit_status_{result.returncode}"
            if not marker:
                output = safe_probe_output(result.stderr or result.stdout or "")
                if output:
                    detail += ":" + output
            PROBE_FAILURES["bubblewrap_sandbox_mounts"] = detail
            diagnostic("Bubblewrap namespace/FD probe failed: " + detail)
            return False

        # Exercise the descriptor-pinned root mount used by the Rust supervisor.
        # The path-based probe above cannot detect regressions specific to --ro-bind-fd
        # on the runtime root, so this second probe verifies /dev directly.
        descriptor_dev_probe = r"""
import sys

mounts = []
for line in open("/proc/self/mountinfo", encoding="utf-8"):
    fields = line.rstrip("\n").split(" - ", 1)
    if len(fields) != 2:
        continue
    mount_fields = fields[0].split()
    super_fields = fields[1].split()
    if len(mount_fields) < 6 or len(super_fields) < 3:
        continue
    try:
        mount_id = int(mount_fields[0])
        parent_id = int(mount_fields[1])
    except ValueError:
        continue
    mounts.append({
        "id": mount_id,
        "parent": parent_id,
        "path": mount_fields[4],
        "options": mount_fields[5].split(","),
        "fs": super_fields[0],
        "source": super_fields[1],
    })

dev_mounts = [mount for mount in mounts if mount["path"] == "/dev"]
root_mounts = [mount for mount in mounts if mount["path"] == "/"]
if not dev_mounts:
    print("NEXAOS_BWRAP_FAILURE:68:dev_mount_missing", file=sys.stderr, flush=True)
    raise SystemExit(68)

# Resolve the root mount stack first, then choose the /dev layer attached to
# the visible root. Follow later same-path layers rather than reading the first
# textual /dev record, which may be a hidden inherited devtmpfs mount.
root_ids = {mount["id"] for mount in root_mounts}
root_bases = [mount for mount in root_mounts if mount["parent"] not in root_ids]
if len(root_bases) != 1:
    print(
        "NEXAOS_BWRAP_FAILURE:70:root_mount_stack_ambiguous:"
        f"count={len(root_bases)}",
        file=sys.stderr,
        flush=True,
    )
    raise SystemExit(70)

root_entry = root_bases[0]
root_visited = set()
while True:
    if root_entry["id"] in root_visited:
        print("NEXAOS_BWRAP_FAILURE:71:root_mount_stack_cycle", file=sys.stderr, flush=True)
        raise SystemExit(71)
    root_visited.add(root_entry["id"])
    next_roots = [
        mount for mount in root_mounts if mount["parent"] == root_entry["id"]
    ]
    if not next_roots:
        break
    if len(next_roots) != 1:
        print("NEXAOS_BWRAP_FAILURE:72:root_mount_stack_branch", file=sys.stderr, flush=True)
        raise SystemExit(72)
    root_entry = next_roots[0]

dev_bases = [
    mount for mount in dev_mounts if mount["parent"] == root_entry["id"]
]
if len(dev_bases) != 1:
    stack = ",".join(
        f"{mount['id']}:{mount['parent']}:{mount['fs']}:{mount['source']}"
        for mount in sorted(dev_mounts, key=lambda item: item["id"])
    )
    print(
        "NEXAOS_BWRAP_FAILURE:73:dev_mount_stack_not_attached_to_visible_root:"
        f"root={root_entry['id']}:base_count={len(dev_bases)}:stack={stack}",
        file=sys.stderr,
        flush=True,
    )
    raise SystemExit(73)

dev_entry = dev_bases[0]
dev_visited = set()
while True:
    if dev_entry["id"] in dev_visited:
        print("NEXAOS_BWRAP_FAILURE:74:dev_mount_stack_cycle", file=sys.stderr, flush=True)
        raise SystemExit(74)
    dev_visited.add(dev_entry["id"])
    next_dev_layers = [
        mount for mount in dev_mounts if mount["parent"] == dev_entry["id"]
    ]
    if not next_dev_layers:
        break
    if len(next_dev_layers) != 1:
        print("NEXAOS_BWRAP_FAILURE:75:dev_mount_stack_branch", file=sys.stderr, flush=True)
        raise SystemExit(75)
    dev_entry = next_dev_layers[0]

mount_options = dev_entry["options"]
fs_type = dev_entry["fs"]
if fs_type != "tmpfs" or "rw" not in mount_options or "ro" in mount_options:
    stack = ",".join(
        f"{mount['id']}:{mount['parent']}:{mount['fs']}:{mount['source']}"
        for mount in sorted(dev_mounts, key=lambda item: item["id"])
    )
    print(
        "NEXAOS_BWRAP_FAILURE:69:dev_mount_mismatch:"
        f"fs={fs_type}:access={'rw' if 'rw' in mount_options else 'ro' if 'ro' in mount_options else 'unspecified'}:"
        f"mount={dev_entry['id']}:parent={dev_entry['parent']}:source={dev_entry['source']}:stack={stack}",
        file=sys.stderr,
        flush=True,
    )
    raise SystemExit(69)
print("NEXAOS_BWRAP_DESCRIPTOR_ROOT_DEV_OK")
"""

        root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            descriptor_command = [
                binary,
                "--die-with-parent",
                "--new-session",
                "--unshare-user",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-net",
                "--unshare-uts",
                "--ro-bind-fd",
                str(root_fd),
                "/",
                "--tmpfs",
                "/sys",
                "--tmpfs",
                "/run",
                "--dir",
                "/proc",
                "--proc",
                "/proc",
                # --dev creates its destination; pre-creating /dev can
                # leave the inherited host devtmpfs visible in this FD-root path.
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/home",
                "--dir",
                "/home/nexa",
                "--chdir",
                "/home/nexa",
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--",
                python,
                "-c",
                descriptor_dev_probe,
            ]
            descriptor_result = subprocess.run(
                descriptor_command,
                check=False,
                capture_output=True,
                text=True,
                timeout=20,
                pass_fds=(root_fd,),
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            )
        finally:
            os.close(root_fd)

        if (
            descriptor_result.returncode != 0
            or descriptor_result.stdout.strip() != "NEXAOS_BWRAP_DESCRIPTOR_ROOT_DEV_OK"
        ):
            marker = next(
                (
                    line.strip()
                    for line in (descriptor_result.stderr or "").splitlines()
                    if line.startswith("NEXAOS_BWRAP_FAILURE:")
                ),
                None,
            )
            detail = marker or f"descriptor_root_exit_status_{descriptor_result.returncode}"
            if not marker:
                output = safe_probe_output(
                    descriptor_result.stderr or descriptor_result.stdout or ""
                )
                if output:
                    detail += ":" + output
            PROBE_FAILURES["bubblewrap_sandbox_mounts"] = detail
            diagnostic("Bubblewrap descriptor-root /dev probe failed: " + detail)
            return False

        diagnostic("Bubblewrap descriptor-root /dev mount probe: passed")
        return True
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        detail = "exception:" + type(error).__name__
        PROBE_FAILURES["bubblewrap_sandbox_mounts"] = detail
        diagnostic("Bubblewrap namespace/FD probe failed: " + detail)
        return False


def landlock_seccomp_helper_self_test_available() -> bool:
    """Run the packaged helper's harmless policy self-test in a disposable Bubblewrap sandbox."""
    binary = shutil.which("bwrap")
    helper = Path("/usr/lib/nexaos/nexa-landlock-exec")
    if binary is None or not helper.is_file():
        diagnostic("Landlock/seccomp helper or Bubblewrap binary is missing")
        return False

    expected_output = (
        "Landlock enforced: app state and /tmp writable; /dev/shm write denied"
    )
    try:
        with tempfile.TemporaryDirectory(prefix="nexa-landlock-helper-probe-") as temporary:
            state_path = Path(temporary) / "app-state"
            state_path.mkdir(mode=0o700)
            state_fd = os.open(
                state_path,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
            )
            helper_fd = os.open(helper, os.O_RDONLY | os.O_CLOEXEC)
            try:
                command = [
                    binary,
                    "--die-with-parent",
                    "--new-session",
                    "--unshare-user",
                    "--unshare-pid",
                    "--unshare-ipc",
                    "--unshare-net",
                    "--unshare-uts",
                    "--ro-bind",
                    "/",
                    "/",
                    "--proc",
                    "/proc",
                    "--dev",
                    "/dev",
                    "--tmpfs",
                    "/tmp",
                    "--tmpfs",
                    "/home",
                    "--dir",
                    "/home/nexa",
                    "--bind-fd",
                    str(state_fd),
                    "/home/nexa",
                    "--ro-bind-fd",
                    str(helper_fd),
                    "/usr/lib/nexaos/nexa-landlock-exec",
                    "--clearenv",
                    "--setenv",
                    "PATH",
                    "/usr/bin:/bin",
                    "--setenv",
                    "LANG",
                    "C.UTF-8",
                    "--",
                    "/usr/lib/nexaos/nexa-landlock-exec",
                    "--self-test",
                ]
                result = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    pass_fds=(state_fd, helper_fd),
                    env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                )
            finally:
                os.close(state_fd)
                os.close(helper_fd)

        if result.returncode != 0 or result.stdout.strip() != expected_output:
            detail = f"exit_status_{result.returncode}"
            output = safe_probe_output(result.stderr or result.stdout or "")
            if output:
                detail += ":" + output
            PROBE_FAILURES["landlock_seccomp_helper_self_test"] = detail
            diagnostic("Landlock/seccomp helper self-test failed: " + detail)
            return False
        return True
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        detail = "exception:" + type(error).__name__
        PROBE_FAILURES["landlock_seccomp_helper_self_test"] = detail
        diagnostic("Landlock/seccomp helper self-test failed: " + detail)
        return False


def systemd_scope_fd_handoff_available() -> bool:
    """Exercise a real user scope, FD inheritance, and effective cgroup controls."""
    systemd_run = shutil.which("systemd-run")
    python = shutil.which("python3")
    systemctl = shutil.which("systemctl")
    if not systemd_run or not python or not systemctl:
        diagnostic("systemd scope smoke test is missing a required system utility")
        return False

    expected = b"NEXAOS_SYSTEMD_SCOPE_FD_HANDOFF_OK"
    success_marker = "NEXAOS_SCOPE_FD_HANDOFF_OK"
    child_probe = r"""
import os
from pathlib import Path
import subprocess
import sys

fd = int(sys.argv[1])
unit = sys.argv[2]
success_marker = sys.argv[3]
expected = b"NEXAOS_SYSTEMD_SCOPE_FD_HANDOFF_OK"

def fail(code, label):
    print(f"NEXAOS_SYSTEMD_SCOPE_FAILURE:{code}:{label}", file=sys.stderr, flush=True)
    raise SystemExit(code)

os.lseek(fd, 0, os.SEEK_SET)
if os.read(fd, len(expected)) != expected:
    fail(41, "descriptor_not_inherited")

cgroup_line = next(
    (line for line in Path("/proc/self/cgroup").read_text().splitlines()
     if line.startswith("0::")),
    None,
)
if cgroup_line is None:
    fail(42, "cgroup_v2_membership_missing")
cgroup_path = cgroup_line[3:]
if not cgroup_path.endswith(unit) or ".." in Path(cgroup_path).parts:
    fail(43, "unexpected_cgroup_path")

cgroup_root = Path("/sys/fs/cgroup").resolve(strict=True)
cgroup_dir = (cgroup_root / cgroup_path.lstrip("/")).resolve(strict=True)
if cgroup_dir != cgroup_root and cgroup_root not in cgroup_dir.parents:
    fail(44, "cgroup_path_escape")

def read(name):
    return (cgroup_dir / name).read_text().strip()

if read("memory.max") != "536870912":
    fail(45, "memory_limit_mismatch")
cpu = read("cpu.max").split()
if len(cpu) != 2 or int(cpu[0]) * 100 != int(cpu[1]) * 150:
    fail(46, "cpu_quota_mismatch")
if read("pids.max") != "256":
    fail(47, "task_limit_mismatch")
io_weight_path = cgroup_dir / "io.weight"
if io_weight_path.exists():
    weights = io_weight_path.read_text().splitlines()
    if not any(line.split()[:2] == ["default", "500"] for line in weights):
        fail(48, "io_weight_mismatch")
else:
    parent_control = (cgroup_dir.parent / "cgroup.subtree_control").read_text().split()
    if "io" in parent_control:
        fail(48, "delegated_io_controller_missing_weight_file")
if str(os.getpid()) not in read("cgroup.procs").split():
    fail(49, "child_missing_from_cgroup_procs")
status = Path("/proc/self/status").read_text().splitlines()
if not any(line.strip() == "NoNewPrivs:\t1" for line in status):
    fail(50, "no_new_privs_missing")

show = subprocess.run(
    ["/usr/bin/systemctl", "--user", "show", unit,
     "--property=ActiveState", "--property=SubState",
     "--property=MemoryAccounting", "--property=CPUAccounting",
     "--property=TasksAccounting", "--property=IOWeight", "--property=KillMode",
     "--property=SendSIGKILL", "--property=CollectMode"],
    check=False, capture_output=True, text=True, timeout=5,
)
if show.returncode != 0:
    show_error = " ".join(show.stderr.split())[:100]
    fail(53, "systemctl_show_failed" + (":" + show_error if show_error else ""))
properties = dict(
    line.split("=", 1) for line in show.stdout.splitlines() if "=" in line
)
if properties.get("ActiveState") != "active" or properties.get("SubState") != "running":
    fail(51, "scope_not_active_running")
if properties.get("IOWeight") != "500":
    fail(56, "io_weight_property_mismatch")
if properties.get("KillMode") != "control-group":
    fail(52, "kill_mode_mismatch")
for name in ("MemoryAccounting", "CPUAccounting", "TasksAccounting", "SendSIGKILL"):
    if properties.get(name) != "yes":
        fail(54, "resource_accounting_or_send_sigkill_disabled")
if properties.get("CollectMode") != "inactive-or-failed":
    fail(55, "collect_mode_mismatch")

print(success_marker)
"""

    unit = f"nexa-sandbox-ci-fd-{os.getpid()}.scope"
    command = [
        systemd_run,
        "--user",
        "--scope",
        "--quiet",
        f"--unit={unit}",
        "--property=MemoryMax=536870912",
        "--property=CPUQuota=150%",
        "--property=TasksMax=256",
        "--property=IOWeight=500",
        "--property=MemoryAccounting=yes",
        "--property=CPUAccounting=yes",
        "--property=TasksAccounting=yes",
        "--property=KillMode=control-group",
        "--property=SendSIGKILL=yes",
        "--property=CollectMode=inactive-or-failed",
        "--",
        python,
        "-c",
        child_probe,
        "--fd-placeholder",
        unit,
        success_marker,
    ]
    try:
        with tempfile.TemporaryFile() as inherited:
            inherited.write(expected)
            inherited.flush()
            inherited.seek(0)
            fd = inherited.fileno()
            command[command.index("--fd-placeholder")] = str(fd)
            import ctypes

            libc = ctypes.CDLL(None, use_errno=True)

            def set_no_new_privs() -> None:
                # Match the Rust supervisor's pre-exec PR_SET_NO_NEW_PRIVS step.
                if libc.prctl(38, 1, 0, 0, 0) != 0:
                    error = ctypes.get_errno()
                    raise OSError(error, os.strerror(error))

            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
                pass_fds=(fd,),
                preexec_fn=set_no_new_privs,
            )
        output_streams = (result.stdout or "", result.stderr or "")
        combined_output = "\n".join(output_streams)
        # The child prints the marker passed by this parent. The FD payload
        # above is a different token and must not be used as the success token.
        # systemd-run may decorate or prefix forwarded output. Count the fixed
        # success token across both streams rather than requiring a bare line.
        # A non-zero status, any child failure token, or duplicate success
        # tokens still fails closed.
        success_count = len(re.findall(re.escape(success_marker), combined_output))
        failure_match = re.search(
            r"NEXAOS_SYSTEMD_SCOPE_FAILURE:[0-9]+:[A-Za-z0-9_.:-]+",
            combined_output,
        )
        failure_marker = failure_match.group(0) if failure_match else None
        if (
            result.returncode != 0
            or failure_marker is not None
            or success_count != 1
        ):
            detail = failure_marker or f"exit_status_{result.returncode}"
            if failure_marker is None:
                output = safe_probe_output(combined_output)
                if output:
                    detail += ":" + output
            PROBE_FAILURES["systemd_scope_fd_handoff"] = detail
            diagnostic("systemd scope FD/cgroup verification failed: " + detail)
            return False
        return True
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        detail = "exception:" + type(error).__name__
        PROBE_FAILURES["systemd_scope_fd_handoff"] = detail
        diagnostic("systemd scope FD/cgroup verification failed: " + detail)
        return False


def supervisor_helper_lifecycle_available() -> bool:
    """Exercise the real Rust READY/GO supervisor with a fixed harmless helper fixture."""
    runner = Path("/usr/lib/nexaos/nexa-supervisor-smoke")
    if not runner.is_file():
        detail = "runner_missing"
        PROBE_FAILURES["supervisor_helper_lifecycle"] = detail
        diagnostic("Supervisor lifecycle probe failed: " + detail)
        return False

    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    bus_address = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if not runtime_dir or not bus_address:
        detail = "user_session_bus_unavailable"
        PROBE_FAILURES["supervisor_helper_lifecycle"] = detail
        diagnostic("Supervisor lifecycle probe failed: " + detail)
        return False

    try:
        result = subprocess.run(
            [str(runner)],
            check=False,
            capture_output=True,
            text=True,
            timeout=45,
            env={
                "XDG_RUNTIME_DIR": runtime_dir,
                "DBUS_SESSION_BUS_ADDRESS": bus_address,
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
            },
        )
    except (OSError, subprocess.SubprocessError) as error:
        detail = "exception:" + type(error).__name__
        PROBE_FAILURES["supervisor_helper_lifecycle"] = detail
        diagnostic("Supervisor lifecycle probe failed: " + detail)
        return False

    if result.returncode != 0 or result.stdout.strip() != "NEXAOS_SUPERVISOR_LIFECYCLE_OK":
        detail = f"exit_status_{result.returncode}"
        output = safe_probe_output(result.stderr or result.stdout or "")
        if output:
            detail += ":" + output
        PROBE_FAILURES["supervisor_helper_lifecycle"] = detail
        diagnostic("Supervisor lifecycle probe failed: " + detail)
        return False
    return True


def process_exists(expected: str) -> bool:
    """Check process comm names only; never read command lines or environments."""
    try:
        entries = Path("/proc").iterdir()
    except OSError:
        return False
    for entry in entries:
        if not entry.name.isdecimal():
            continue
        try:
            name = (entry / "comm").read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            continue
        if name == expected:
            return True
    return False


def main() -> int:
    diagnostic(
        "main entered; DISPLAY set=" + str(bool(os.environ.get("DISPLAY")))
        + "; DBUS session set=" + str(bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS")))
        + "; desktop=" + os.environ.get("XDG_CURRENT_DESKTOP", "unset")[:80]
    )
    checks = {
        "bubblewrap_binary": bubblewrap_available(),
        "bubblewrap_security_options": bubblewrap_security_options_available(),
        "bubblewrap_sandbox_mounts": False,
        "landlock_seccomp_helper_self_test": False,
        "systemd_scope_fd_handoff": False,
        "supervisor_helper_lifecycle": False,
        "x11_display": bool(os.environ.get("DISPLAY")),
        "dbus_session_bus": bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS")),
        "lxqt_session": process_exists("lxqt-session"),
        "lxqt_panel": process_exists("lxqt-panel"),
        "welcome_window": False,
        "welcome_controls": False,
        "qt_keyboard_activation": False,
        "task_manager_sampling": False,
        "qt_mouse_activation": False,
        "file_browser_dialog": False,
    }
    failures: list[str] = []
    # LXQt starts autostart applications while its remaining session
    # components may still be coming up. Wait briefly, but fail closed.
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline and not all(checks[name] for name in (
        "x11_display", "dbus_session_bus", "lxqt_session", "lxqt_panel"
    )):
        time.sleep(0.5)
        checks["x11_display"] = bool(os.environ.get("DISPLAY"))
        checks["dbus_session_bus"] = bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS"))
        checks["lxqt_session"] = process_exists("lxqt-session")
        checks["lxqt_panel"] = process_exists("lxqt-panel")

    report = {"schema_version": 1, "status": "failed", "checks": checks, "failures": failures}

    # Do not attempt GUI tests when the session prerequisites are missing.
    if not all(checks[name] for name in (
        "x11_display", "dbus_session_bus", "lxqt_session", "lxqt_panel"
    )):
        failures.extend(name for name in (
            "x11_display", "dbus_session_bus", "lxqt_session", "lxqt_panel"
        ) if not checks[name])
        send_report(report)
        return 1

    checks["bubblewrap_sandbox_mounts"] = bubblewrap_sandbox_mounts_available()
    diagnostic(
        "Bubblewrap namespace/mount/FD smoke test: "
        + ("passed" if checks["bubblewrap_sandbox_mounts"] else "failed")
    )
    checks["landlock_seccomp_helper_self_test"] = landlock_seccomp_helper_self_test_available()
    diagnostic(
        "Landlock/seccomp helper self-test: "
        + ("passed" if checks["landlock_seccomp_helper_self_test"] else "failed")
    )
    checks["systemd_scope_fd_handoff"] = systemd_scope_fd_handoff_available()
    diagnostic(
        "systemd scope descriptor/cgroup smoke test: "
        + ("passed" if checks["systemd_scope_fd_handoff"] else "failed")
    )
    checks["supervisor_helper_lifecycle"] = supervisor_helper_lifecycle_available()
    diagnostic(
        "Rust supervisor READY/GO lifecycle: "
        + ("passed" if checks["supervisor_helper_lifecycle"] else "failed")
    )

    diagnostic("session prerequisites passed; creating QApplication")
    try:
        app = QApplication(sys.argv[:1])
        window = NexaWelcome()
        window.show()
    except Exception as error:
        diagnostic("GUI startup exception: " + traceback.format_exc())
        report["failures"].append(f"startup_exception:{type(error).__name__}")
        report["status"] = "failed"
        try:
            send_report(report)
        except Exception as report_error:
            diagnostic("unable to transmit GUI-startup failure report: " + type(report_error).__name__)
        return 2
    diagnostic("NexaOS Welcome window shown")

    def run_checks() -> None:
        try:
            QTest.qWait(250)
            checks["welcome_window"] = (
                window.isVisible() and window.width() >= 760 and window.height() >= 520
            )

            buttons = {
                button.text(): button
                for button in window.findChildren(QPushButton)
            }
            expected = {
                "Open Files", "Appearance", "Display", "Keyboard & Mouse",
                "System Settings", "Windows App Preview", "Task Manager",
            }
            checks["welcome_controls"] = expected <= set(buttons)

            task_button = buttons.get("Task Manager")
            if task_button is not None:
                modal_result: dict[str, bool] = {}

                def inspect_task_manager() -> None:
                    dialog = QApplication.activeModalWidget()
                    if dialog is None:
                        modal_result["valid"] = False
                        return
                    timer = getattr(dialog, "timer", None)
                    modal_result["valid"] = (
                        dialog.windowTitle() == "NexaOS Task Manager"
                        and timer is not None
                        and timer.interval() == 1200
                        and timer.isActive()
                    )
                    dialog.close()

                QTimer.singleShot(350, inspect_task_manager)
                window.activateWindow()
                window.raise_()
                task_button.setFocus(Qt.FocusReason.OtherFocusReason)
                QTest.qWait(100)
                # Space is the standard keyboard activation key for a focused
                # QPushButton; use the real focused widget rather than Return's
                # default-button behavior, which varies with window activation.
                QTest.keyClick(task_button, Qt.Key.Key_Space)
                QTest.qWait(400)
                checks["qt_keyboard_activation"] = modal_result.get("valid", False)

            # Exercise sampling independently of keyboard activation. The old
            # check copied the dialog-open result into both fields, so one
            # activation failure falsely masked whether procfs sampling worked.
            manager = NexaTaskManager(window)
            sample_ticks: list[bool] = []
            manager.timer.timeout.connect(lambda: sample_ticks.append(True))
            manager.show()
            QTest.qWait(1350)
            checks["task_manager_sampling"] = (
                manager.timer.isActive()
                and bool(sample_ticks)
                and bool(manager._snapshot)
                and manager.process_table.rowCount() > 0
                and manager.memory_label.text().startswith("Memory:")
            )
            manager.close()

            files_button = buttons.get("Open Files")
            if files_button is not None:
                modal_result = {}

                def inspect_file_browser() -> None:
                    dialog = QApplication.activeModalWidget()
                    if dialog is None:
                        modal_result["valid"] = False
                        return
                    modal_result["valid"] = (
                        dialog.windowTitle() == "NexaOS Files"
                        and getattr(dialog, "table", None) is not None
                        and getattr(dialog, "new_folder_button", None) is not None
                        and dialog.new_folder_button.isEnabled()
                        and dialog.current == Path.home().resolve()
                    )
                    dialog.close()

                QTimer.singleShot(350, inspect_file_browser)
                QTest.mouseClick(files_button, Qt.MouseButton.LeftButton)
                # Allow the same scheduled inspection to run deterministically.
                QTest.qWait(400)
                checks["qt_mouse_activation"] = modal_result.get("valid", False)
                checks["file_browser_dialog"] = modal_result.get("valid", False)

            for name in REQUIRED_CHECKS:
                if not checks[name]:
                    detail = PROBE_FAILURES.get(name)
                    failures.append(f"{name}:{detail}" if detail else name)

        except Exception as error:  # report the failure instead of silently timing out
            diagnostic("GUI check exception: " + traceback.format_exc())
            failures.append(f"exception:{type(error).__name__}")
        finally:
            report["status"] = "passed" if not failures and all(checks.values()) else "failed"
            diagnostic("GUI checks finished; status=" + report["status"])
            window.close()
            try:
                send_report(report)
            except Exception as report_error:
                # Preserve a bounded failure classification for the system diagnostic.
                diagnostic("unable to transmit GUI-check final report: " + type(report_error).__name__)
                # Without the host report channel, the QEMU test must fail closed.
                app.exit(2)
                return
            app.exit(0 if report["status"] == "passed" else 1)

    QTimer.singleShot(1200, run_checks)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
