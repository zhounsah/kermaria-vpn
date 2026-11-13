"""LAB_ONLY : groupe Windows isolé, arrêt borné par handle de Job Object."""
import ctypes
from ctypes import wintypes
import subprocess
import time

kernel = ctypes.WinDLL("kernel32", use_last_error=True)
SIZE_T = ctypes.c_size_t
LARGE_INTEGER = ctypes.c_longlong

class BasicLimit(ctypes.Structure):
    _fields_ = [("ProcessUserTime",LARGE_INTEGER),("JobUserTime",LARGE_INTEGER),("Flags",wintypes.DWORD),
                ("MinWorkingSet",SIZE_T),("MaxWorkingSet",SIZE_T),("ActiveProcessLimit",wintypes.DWORD),
                ("Affinity",SIZE_T),("PriorityClass",wintypes.DWORD),("SchedulingClass",wintypes.DWORD)]
class IoCounters(ctypes.Structure):
    _fields_ = [(name,ctypes.c_ulonglong) for name in ("ReadOps","WriteOps","OtherOps","ReadBytes","WriteBytes","OtherBytes")]
class ExtendedLimit(ctypes.Structure):
    _fields_ = [("Basic",BasicLimit),("Io",IoCounters),("ProcessMemoryLimit",SIZE_T),("JobMemoryLimit",SIZE_T),
                ("PeakProcessMemoryUsed",SIZE_T),("PeakJobMemoryUsed",SIZE_T)]
class BasicAccounting(ctypes.Structure):
    _fields_ = [("TotalUserTime",LARGE_INTEGER),("TotalKernelTime",LARGE_INTEGER),("PeriodUserTime",LARGE_INTEGER),
                ("PeriodKernelTime",LARGE_INTEGER),("TotalPageFaultCount",wintypes.DWORD),("TotalProcesses",wintypes.DWORD),
                ("ActiveProcesses",wintypes.DWORD),("TotalTerminatedProcesses",wintypes.DWORD)]

kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p,wintypes.LPCWSTR]
kernel.CreateJobObjectW.restype = wintypes.HANDLE
kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD]
kernel.SetInformationJobObject.restype = wintypes.BOOL
kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE,wintypes.HANDLE]
kernel.AssignProcessToJobObject.restype = wintypes.BOOL
kernel.QueryInformationJobObject.argtypes = [wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD,ctypes.c_void_p]
kernel.QueryInformationJobObject.restype = wintypes.BOOL
kernel.TerminateJobObject.argtypes = [wintypes.HANDLE,wintypes.UINT]
kernel.TerminateJobObject.restype = wintypes.BOOL
kernel.CloseHandle.argtypes = [wintypes.HANDLE]
kernel.CloseHandle.restype = wintypes.BOOL

def check(value):
    if not value:
        raise ctypes.WinError(ctypes.get_last_error())

def active(job):
    data = BasicAccounting()
    check(kernel.QueryInformationJobObject(job, 1, ctypes.byref(data), ctypes.sizeof(data), None))
    return data.ActiveProcesses

def wait_empty(job, timeout=8):
    end = time.monotonic()+timeout
    while active(job):
        if time.monotonic() >= end:
            raise RuntimeError("processus du job non récoltés")
        time.sleep(.05)

def run(command, cwd, env, timeout=120):
    job = kernel.CreateJobObjectW(None,None)
    check(job)
    process = None
    assigned = False
    try:
        limits = ExtendedLimit()
        limits.Basic.Flags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        check(kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
        # The JS test waits for one byte before starting API, Vite or browser.
        process = subprocess.Popen(command,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        check(kernel.AssignProcessToJobObject(job, wintypes.HANDLE(int(process._handle))))
        assigned = True
        process.stdin.write("G"); process.stdin.flush(); process.stdin.close(); process.stdin = None
        try:
            out, err = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            check(kernel.TerminateJobObject(job,1))
            process.communicate(timeout=8)
            wait_empty(job)
            raise RuntimeError("test navigateur expiré ; job isolé arrêté") from exc
        remaining = active(job)
        if remaining:
            check(kernel.TerminateJobObject(job,1))
            wait_empty(job)
            raise RuntimeError("processus résiduels du test arrêtés ; nettoyage autonome non confirmé")
        return subprocess.CompletedProcess(command,process.returncode,out,err)
    finally:
        if process is not None and not assigned and process.poll() is None:
            # The child is still behind the startup gate and has no descendants.
            process.stdin.close()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()  # Windows Popen handle, not a recycled Linux PID.
                process.wait(timeout=5)
        check(kernel.CloseHandle(job))
