"""
DEVFORGE MCP-05C — Windows Job Object & Process Resource Guard

Provides real OS-level Win32 Job Object resource boundaries for Python evaluator
subprocesses on Windows:
  - Hard process/job memory cap (JOB_OBJECT_LIMIT_PROCESS_MEMORY + JOB_OBJECT_LIMIT_JOB_MEMORY)
  - Hard active process limit (JOB_OBJECT_LIMIT_ACTIVE_PROCESS) to stop fork/spawn bombs
  - Kill-on-job-close & explicit TerminateJobObject cleanup (kills entire child tree)
  - UI restrictions (blocks clipboard read/write, display/system parameter mutation, exit windows)

HONEST SECURITY BOUNDARY:
  Windows Job Objects enforce process-tree termination, memory ceilings, active-process
  ceilings, and UI handle isolation. Without AppContainer ACLs + kernel network firewall
  (WFP/container), a Job Object alone does NOT isolate host filesystem read ACLs or
  outbound sockets. Therefore `allow_untrusted_runtime` MUST remain False (fail-closed)
  for untrusted code on bare Windows desktop hosts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence


_WIN32 = sys.platform == "win32"

# Win32 constants (Windows 10 / ctypes)
JobObjectBasicLimitInformation = 2
JobObjectBasicUIRestrictions = 4
JobObjectExtendedLimitInformation = 9

JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

JOB_OBJECT_UILIMIT_HANDLES = 0x00000001
JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002
JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008
JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010
JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020
JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040
JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080
JOB_OBJECT_UILIMIT_ALL = (
    JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
)

_SAFE_ENV_KEYS = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "PATHEXT")


@dataclass(frozen=True)
class GuardedExecutionResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    job_object_attached: bool
    job_limit_error: str
    memory_limit_mb: int
    max_active_processes: int
    elapsed_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def build_minimal_child_env(workspace: Path, *, extra_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Return scrubbed minimal OS environment omitting user profile/home/API secrets."""
    env = {k: v for k, v in os.environ.items() if k in _SAFE_ENV_KEYS}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONPATH"] = str(workspace)
    if extra_env:
        for k, v in extra_env.items():
            env[str(k)] = str(v)
    return env


def _setup_win32_job_structs():
    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
        _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]

    return JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS


def run_subprocess_with_win32_job(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Optional[Mapping[str, str]] = None,
    timeout_s: float = 20.0,
    memory_limit_mb: int = 256,
    max_active_processes: int = 2,
) -> GuardedExecutionResult:
    """
    Execute a child command guarded by a Windows Job Object (when on win32)
    plus hard timeout & tree termination.
    """
    t0 = time.perf_counter()
    mem_bytes = max(32, int(memory_limit_mb)) * 1024 * 1024
    proc_cap = max(1, int(max_active_processes))
    eff_env = dict(env) if env is not None else build_minimal_child_env(cwd)

    if not _WIN32:
        try:
            res = subprocess.run(
                list(cmd),
                cwd=str(cwd),
                env=eff_env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            return GuardedExecutionResult(
                returncode=res.returncode,
                stdout=res.stdout,
                stderr=res.stderr,
                timed_out=False,
                job_object_attached=False,
                job_limit_error="Non-Windows host (Win32 Job Object unavailable)",
                memory_limit_mb=int(memory_limit_mb),
                max_active_processes=proc_cap,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except subprocess.TimeoutExpired as exc:
            return GuardedExecutionResult(
                returncode=-1,
                stdout=str(exc.stdout or ""),
                stderr=f"TIMEOUT after {timeout_s}s",
                timed_out=True,
                job_object_attached=False,
                job_limit_error="Non-Windows host",
                memory_limit_mb=int(memory_limit_mb),
                max_active_processes=proc_cap,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    EXT_LIMIT, UI_LIMIT = _setup_win32_job_structs()
    job_handle = kernel32.CreateJobObjectW(None, None)
    job_attached = False
    job_err = ""

    if job_handle:
        ext = EXT_LIMIT()
        ext.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        )
        ext.BasicLimitInformation.ActiveProcessLimit = proc_cap
        ext.ProcessMemoryLimit = mem_bytes
        ext.JobMemoryLimit = mem_bytes

        if not kernel32.SetInformationJobObject(
            job_handle,
            JobObjectExtendedLimitInformation,
            ctypes.byref(ext),
            ctypes.sizeof(ext),
        ):
            job_err = f"SetInformationJobObject(Ext) err={ctypes.get_last_error()}"

        ui = UI_LIMIT()
        ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_ALL
        kernel32.SetInformationJobObject(
            job_handle,
            JobObjectBasicUIRestrictions,
            ctypes.byref(ui),
            ctypes.sizeof(ui),
        )

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd),
        env=eff_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=creation_flags,
    )

    try:
        if job_handle:
            proc_handle = int(getattr(proc, "_handle", 0) or 0)
            if proc_handle:
                ok_assign = kernel32.AssignProcessToJobObject(job_handle, wintypes.HANDLE(proc_handle))
                if ok_assign:
                    job_attached = True
                else:
                    err_code = ctypes.get_last_error()
                    job_err = f"AssignProcessToJobObject failed (winerror={err_code})"

        timed_out = False
        try:
            stdout_data, stderr_data = proc.communicate(timeout=timeout_s)
            rc = proc.returncode if proc.returncode is not None else -1
        except subprocess.TimeoutExpired:
            timed_out = True
            if job_handle and job_attached:
                kernel32.TerminateJobObject(job_handle, 1)
            else:
                proc.kill()
            try:
                stdout_data, stderr_data = proc.communicate(timeout=5)
            except Exception:
                stdout_data, stderr_data = "", ""
            rc = -1
            if not stderr_data:
                stderr_data = f"TIMEOUT after {timeout_s}s"
    finally:
        if job_handle:
            try:
                kernel32.TerminateJobObject(job_handle, 0)
            except Exception:
                pass
            kernel32.CloseHandle(job_handle)

    return GuardedExecutionResult(
        returncode=rc,
        stdout=stdout_data or "",
        stderr=stderr_data or "",
        timed_out=timed_out,
        job_object_attached=job_attached,
        job_limit_error=job_err,
        memory_limit_mb=int(memory_limit_mb),
        max_active_processes=proc_cap,
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def default_active_process_cap() -> int:
    """Return 2 under a Windows venv launcher shim (shim + base python.exe), else 1."""
    return 2 if (_WIN32 and sys.prefix != sys.base_prefix) else 1


def verify_win32_job_object_support() -> Dict[str, Any]:
    """Quick smoke diagnostic verifying whether nested Win32 Job Objects attach on this host."""
    if not _WIN32:
        return {"supported": False, "reason": "non_win32_platform"}
    res = run_subprocess_with_win32_job(
        [sys.executable, "-c", "print('job_ok')"],
        cwd=Path.cwd(),
        timeout_s=10.0,
        memory_limit_mb=128,
        max_active_processes=default_active_process_cap(),
    )
    return {
        "supported": bool(res.job_object_attached and res.returncode == 0),
        "returncode": res.returncode,
        "job_object_attached": res.job_object_attached,
        "job_limit_error": res.job_limit_error,
        "stdout": res.stdout.strip(),
    }
