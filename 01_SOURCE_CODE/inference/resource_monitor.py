"""
DEVFORGE V2 — Hardware Resource Monitor

Detects live CPU, RAM, CUDA GPU, and VRAM availability without external dependencies,
maps systems onto 4GB strict / 8GB balanced / 16GB+ expanded profiles, and enforces
OOM-safe admission checks before attempting to load full model weights.
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
import os
import platform
from typing import Any, Dict, Optional

from .config_schema import HardwareMemoryProfile, QuantizationMode


@dataclass(frozen=True)
class ResourceSnapshot:
    """Point-in-time host hardware telemetry."""
    os_name: str
    python_version: str
    cpu_count: int
    total_ram_gb: float
    available_ram_gb: float
    used_ram_gb: float
    ram_used_percent: float
    process_rss_mb: Optional[float]
    cuda_available: bool
    gpu_count: int
    gpu_name: Optional[str]
    total_vram_gb: float
    free_vram_gb: float
    allocated_vram_gb: float
    bitsandbytes_available: bool
    active_profile: HardwareMemoryProfile

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["active_profile"] = self.active_profile.value
        return data


@dataclass(frozen=True)
class LoadFeasibilityReport:
    """Memory admission decision for loading a model + optional adapter."""
    allowed: bool
    profile: HardwareMemoryProfile
    recommended_quantization: QuantizationMode
    estimated_ram_gb: float
    estimated_vram_gb: float
    available_ram_gb: float
    free_vram_gb: float
    reason: str
    should_use_cloud_fallback: bool = False


class ResourceMonitor:
    """Monitors host CPU/RAM/GPU resources and evaluates model loading safety."""

    # Conservative estimated resident footprints for Qwen2.5-Coder-1.5B + LoRA adapter + KV cache
    MODEL_MEMORY_ESTIMATES_GB: Dict[QuantizationMode, Dict[str, float]] = {
        QuantizationMode.FP32: {"ram": 6.4, "vram": 0.0},
        QuantizationMode.FP16: {"ram": 1.2, "vram": 3.4},
        QuantizationMode.BF16: {"ram": 1.2, "vram": 3.4},
        QuantizationMode.INT8: {"ram": 1.5, "vram": 2.2},
        QuantizationMode.NF4_4BIT: {"ram": 1.5, "vram": 1.6},
    }

    def __init__(
        self,
        profile_override: Optional[HardwareMemoryProfile] = None,
        safety_headroom_gb: float = 0.5,
    ) -> None:
        self.profile_override = profile_override
        self.safety_headroom_gb = max(0.25, float(safety_headroom_gb))

    def get_snapshot(self, *, probe_torch: bool = False) -> ResourceSnapshot:
        """Capture live RAM, process RSS, CPU, and GPU telemetry without eagerly importing PyTorch."""
        total_ram_gb, available_ram_gb = self._read_system_memory_gb()
        used_ram_gb = max(0.0, total_ram_gb - available_ram_gb)
        used_pct = round((used_ram_gb / total_ram_gb) * 100.0, 2) if total_ram_gb > 0 else 0.0
        process_rss_mb = self._read_process_rss_mb()

        cuda_available = False
        gpu_count = 0
        gpu_name: Optional[str] = None
        total_vram_gb = 0.0
        free_vram_gb = 0.0
        allocated_vram_gb = 0.0
        bitsandbytes_available = False

        try:
            import importlib.util
            bitsandbytes_available = importlib.util.find_spec("bitsandbytes") is not None
        except Exception:
            bitsandbytes_available = False

        import sys as _sys
        if probe_torch or "torch" in _sys.modules:
            try:
                import torch  # type: ignore
                if torch.cuda.is_available():
                    cuda_available = True
                    gpu_count = int(torch.cuda.device_count())
                    gpu_name = torch.cuda.get_device_name(0)
                    free_bytes, total_bytes = torch.cuda.mem_get_info(0)
                    total_vram_gb = round(total_bytes / (1024 ** 3), 3)
                    free_vram_gb = round(free_bytes / (1024 ** 3), 3)
                    allocated_vram_gb = round(torch.cuda.memory_allocated(0) / (1024 ** 3), 3)
            except Exception:
                pass

        profile = self.profile_override or self.classify_profile(
            total_ram_gb=total_ram_gb,
            cuda_available=cuda_available,
            total_vram_gb=total_vram_gb,
        )

        return ResourceSnapshot(
            os_name=f"{platform.system()} {platform.release()}",
            python_version=platform.python_version(),
            cpu_count=os.cpu_count() or 1,
            total_ram_gb=round(total_ram_gb, 3),
            available_ram_gb=round(available_ram_gb, 3),
            used_ram_gb=round(used_ram_gb, 3),
            ram_used_percent=used_pct,
            process_rss_mb=process_rss_mb,
            cuda_available=cuda_available,
            gpu_count=gpu_count,
            gpu_name=gpu_name,
            total_vram_gb=total_vram_gb,
            free_vram_gb=free_vram_gb,
            allocated_vram_gb=allocated_vram_gb,
            bitsandbytes_available=bitsandbytes_available,
            active_profile=profile,
        )

    @staticmethod
    def classify_profile(
        total_ram_gb: float,
        cuda_available: bool,
        total_vram_gb: float,
    ) -> HardwareMemoryProfile:
        """Classify host hardware into 4GB strict, 8GB balanced, or 16GB+ expanded."""
        if cuda_available and total_vram_gb >= 12.0 and total_ram_gb >= 12.0:
            return HardwareMemoryProfile.EXPANDED_16GB
        if not cuda_available and total_ram_gb <= 5.5:
            return HardwareMemoryProfile.STRICT_4GB
        if total_ram_gb <= 5.5 and total_vram_gb < 6.0:
            return HardwareMemoryProfile.STRICT_4GB
        if total_ram_gb >= 14.0:
            return HardwareMemoryProfile.EXPANDED_16GB
        return HardwareMemoryProfile.BALANCED_8GB

    def assess_load_feasibility(
        self,
        requested_quantization: QuantizationMode = QuantizationMode.AUTO,
        estimated_ram_override_gb: Optional[float] = None,
        estimated_vram_override_gb: Optional[float] = None,
        allow_cloud_fallback: bool = False,
        snapshot: Optional[ResourceSnapshot] = None,
    ) -> LoadFeasibilityReport:
        """
        Evaluate whether the host can safely load the target model without crashing with OOM.
        """
        snap = snapshot or self.get_snapshot()
        quant = self._resolve_quantization(requested_quantization, snap)

        est = self.MODEL_MEMORY_ESTIMATES_GB.get(quant, {"ram": 6.4, "vram": 0.0})
        est_ram = float(estimated_ram_override_gb if estimated_ram_override_gb is not None else est["ram"])
        est_vram = float(estimated_vram_override_gb if estimated_vram_override_gb is not None else est["vram"])

        # Adjust CPU path when CUDA unavailable
        if not snap.cuda_available and est_vram > 0.0 and estimated_ram_override_gb is None:
            est_ram = max(est_ram, est_vram * 1.15)
            est_vram = 0.0

        ram_needed = est_ram + self.safety_headroom_gb
        if snap.available_ram_gb < ram_needed:
            return LoadFeasibilityReport(
                allowed=False,
                profile=snap.active_profile,
                recommended_quantization=quant,
                estimated_ram_gb=round(est_ram, 3),
                estimated_vram_gb=round(est_vram, 3),
                available_ram_gb=snap.available_ram_gb,
                free_vram_gb=snap.free_vram_gb,
                reason=(
                    f"Insufficient free RAM for {quant.value}: need ~{ram_needed:.2f} GB "
                    f"({est_ram:.2f} GB model + {self.safety_headroom_gb:.2f} GB safety headroom), "
                    f"only {snap.available_ram_gb:.2f} GB available on {snap.total_ram_gb:.2f} GB host."
                ),
                should_use_cloud_fallback=allow_cloud_fallback,
            )

        if est_vram > 0.0:
            if not snap.cuda_available:
                return LoadFeasibilityReport(
                    allowed=False,
                    profile=snap.active_profile,
                    recommended_quantization=quant,
                    estimated_ram_gb=round(est_ram, 3),
                    estimated_vram_gb=round(est_vram, 3),
                    available_ram_gb=snap.available_ram_gb,
                    free_vram_gb=0.0,
                    reason=f"Requested GPU precision {quant.value} requires CUDA GPU, but CUDA is unavailable.",
                    should_use_cloud_fallback=allow_cloud_fallback,
                )
            vram_needed = est_vram + 0.3
            if snap.free_vram_gb < vram_needed:
                return LoadFeasibilityReport(
                    allowed=False,
                    profile=snap.active_profile,
                    recommended_quantization=quant,
                    estimated_ram_gb=round(est_ram, 3),
                    estimated_vram_gb=round(est_vram, 3),
                    available_ram_gb=snap.available_ram_gb,
                    free_vram_gb=snap.free_vram_gb,
                    reason=(
                        f"Insufficient free VRAM for {quant.value}: need ~{vram_needed:.2f} GB, "
                        f"only {snap.free_vram_gb:.2f} GB free."
                    ),
                    should_use_cloud_fallback=allow_cloud_fallback,
                )

        return LoadFeasibilityReport(
            allowed=True,
            profile=snap.active_profile,
            recommended_quantization=quant,
            estimated_ram_gb=round(est_ram, 3),
            estimated_vram_gb=round(est_vram, 3),
            available_ram_gb=snap.available_ram_gb,
            free_vram_gb=snap.free_vram_gb,
            reason=f"Resource check passed under {snap.active_profile.value} using {quant.value}.",
            should_use_cloud_fallback=False,
        )

    @staticmethod
    def _resolve_quantization(requested: QuantizationMode, snap: ResourceSnapshot) -> QuantizationMode:
        """Pick safest supported precision when AUTO is requested."""
        if requested != QuantizationMode.AUTO:
            return requested
        if snap.cuda_available:
            if snap.bitsandbytes_available and snap.free_vram_gb < 6.0:
                return QuantizationMode.NF4_4BIT
            try:
                import torch  # type: ignore
                major, _ = torch.cuda.get_device_capability(0)
                if major >= 8 and snap.free_vram_gb >= 4.0:
                    return QuantizationMode.BF16
            except Exception:
                pass
            if snap.free_vram_gb >= 4.0:
                return QuantizationMode.FP16
            if snap.bitsandbytes_available:
                return QuantizationMode.NF4_4BIT
        # CPU path
        if snap.bitsandbytes_available and snap.available_ram_gb < 4.5:
            return QuantizationMode.NF4_4BIT
        return QuantizationMode.FP32

    @staticmethod
    def _read_system_memory_gb() -> tuple[float, float]:
        """Read host physical memory using psutil or OS-native APIs."""
        try:
            import psutil  # type: ignore
            vm = psutil.virtual_memory()
            return vm.total / (1024 ** 3), vm.available / (1024 ** 3)
        except Exception:
            pass

        if os.name == "nt":
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                return stat.ullTotalPhys / (1024 ** 3), stat.ullAvailPhys / (1024 ** 3)

        # POSIX /proc/meminfo fallback
        meminfo_path = "/proc/meminfo"
        if os.path.exists(meminfo_path):
            total_kb = 0.0
            avail_kb = 0.0
            with open(meminfo_path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        total_kb = float(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail_kb = float(line.split()[1])
            if total_kb > 0:
                return total_kb / (1024 ** 2), avail_kb / (1024 ** 2)

        return 0.0, 0.0

    @staticmethod
    def _read_process_rss_mb() -> Optional[float]:
        """Read current Python process RSS in megabytes."""
        try:
            import psutil  # type: ignore
            return round(psutil.Process(os.getpid()).memory_info().rss / (1024 ** 2), 2)
        except Exception:
            pass

        if os.name == "nt":
            try:
                class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                    _fields_ = [
                        ("cb", ctypes.c_ulong),
                        ("PageFaultCount", ctypes.c_ulong),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t),
                    ]

                counters = PROCESS_MEMORY_COUNTERS()
                counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
                handle = ctypes.windll.kernel32.GetCurrentProcess()  # type: ignore[attr-defined]
                if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):  # type: ignore[attr-defined]
                    return round(counters.WorkingSetSize / (1024 ** 2), 2)
            except Exception:
                pass
        return None
