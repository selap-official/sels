"""PC 사양에 맞는 LLM 모델 고르기.

config.yaml 의 llm.model 을 auto 로 두면, 이 PC 의 메모리와 그래픽 메모리를 보고 아래 단계 중 하나를 고른다.
이미 내려받은 모델이 있으면 그중 사양에 맞는 가장 큰 것을 쓴다. 단계는 llm.models 로 바꿀 수 있다.

모델은 경보를 설명하기만 한다. 탐지와 차단은 규칙이 하므로 모델이 없어도 관제는 그대로 동작한다.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys

log = logging.getLogger("sels.llm")

# 낮은 사양 → 높은 사양 순서. min_ram_gb 또는 min_vram_gb 중 하나를 채우면 그 단계를 쓸 수 있다.
DEFAULT_CASES = [
    {"key": "light", "name": "가벼움", "model": "qwen3:4b", "min_ram_gb": 8, "min_vram_gb": 4, "size_gb": 3,
     "note": "그래픽카드 없이도 동작. 설명이 짧고 단순함"},
    {"key": "standard", "name": "표준", "model": "qwen2.5:7b", "min_ram_gb": 16, "min_vram_gb": 6, "size_gb": 5,
     "note": "대부분의 사무용 PC·서버에 권장"},
    {"key": "high", "name": "고성능", "model": "qwen2.5:14b", "min_ram_gb": 32, "min_vram_gb": 12, "size_gb": 9,
     "note": "설명이 가장 자세함. 그래픽카드가 없으면 경보 1건에 몇 분 걸릴 수 있음"},
]
_HW: dict | None = None


def cases(llm_cfg: dict | None = None) -> list[dict]:
    """설정의 llm.models 가 있으면 그것을, 없으면 기본 단계를 돌려준다 (낮은 사양부터)."""
    out = []
    for i, c in enumerate((llm_cfg or {}).get("models") or []):
        if not isinstance(c, dict) or not str(c.get("model") or "").strip():
            continue
        try:
            out.append({"key": str(c.get("key") or f"case{i + 1}")[:32], "name": str(c.get("name") or c["model"])[:40],
                        "model": str(c["model"]).strip()[:80], "min_ram_gb": float(c.get("min_ram_gb") or 0),
                        "min_vram_gb": float(c.get("min_vram_gb") or 0), "size_gb": float(c.get("size_gb") or 0),
                        "note": str(c.get("note") or "")[:200]})
        except (TypeError, ValueError):
            continue
    if not out:
        out = [dict(c) for c in DEFAULT_CASES]
    return sorted(out, key=lambda c: (c["min_ram_gb"], c["min_vram_gb"]))


def _ram_gb() -> float:
    try:
        if sys.platform == "win32":
            import ctypes

            class MEM(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MEM()
            m.dwLength = ctypes.sizeof(MEM)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
                return m.ullTotalPhys / 1024 ** 3
            return 0.0
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
    except (OSError, ValueError, AttributeError):
        return 0.0


def _vram_gb(run=None) -> float:
    """NVIDIA 그래픽 메모리(GB). 확인할 수 없으면 0 (그러면 메모리만 보고 고른다)."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        return 0.0
    try:
        p = (run or subprocess.run)([exe, "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
                                    capture_output=True, timeout=8, shell=False, stdin=subprocess.DEVNULL)
        vals = [float(x) for x in p.stdout.decode("ascii", "replace").split() if x.strip().replace(".", "").isdigit()]
        return max(vals) / 1024 if vals else 0.0
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0.0


def hardware(refresh: bool = False) -> dict:
    global _HW
    if _HW is None or refresh:
        _HW = {"ram_gb": round(_ram_gb(), 1), "vram_gb": round(_vram_gb(), 1), "cpus": os.cpu_count() or 0}
    return dict(_HW)


def fits(case: dict, hw: dict) -> bool:
    ram, vram = float(hw.get("ram_gb") or 0), float(hw.get("vram_gb") or 0)
    # 메모리 표기는 실제보다 조금 작게 나온다 (16GB PC 가 15.8 로 보임) → 5% 여유
    return (case["min_ram_gb"] > 0 and ram >= case["min_ram_gb"] * 0.95) or \
           (case["min_vram_gb"] > 0 and vram >= case["min_vram_gb"] * 0.95)


def recommend(hw: dict, cs: list[dict]) -> dict | None:
    """이 사양에서 쓸 수 있는 가장 높은 단계. 하나도 못 쓰면 None (LLM 없이 규칙 기반으로 동작)."""
    ok = [c for c in cs if fits(c, hw)]
    return ok[-1] if ok else None


def same_model(installed: str, want: str) -> bool:
    return installed == want or installed == want + ":latest" or (":" not in want and installed.split(":")[0] == want)


def pick_installed(installed: list[str], cs: list[dict], rec: dict | None) -> dict | None:
    """내려받아 둔 모델 중에서 고른다. 권장 단계 이하에서 가장 높은 것, 없으면 그보다 높은 것 중 가장 낮은 것."""
    have = [c for c in cs if any(same_model(n, c["model"]) for n in installed)]
    if not have:
        return None
    if rec is None:
        return have[0]
    idx = cs.index(rec) if rec in cs else len(cs) - 1
    low = [c for c in have if cs.index(c) <= idx]
    return low[-1] if low else have[0]


def info(llm_cfg: dict | None = None, installed: list[str] | None = None) -> dict:
    cs, hw = cases(llm_cfg), hardware()
    rec = recommend(hw, cs)
    return {"hardware": hw, "recommended": rec["key"] if rec else None,
            "recommended_model": rec["model"] if rec else None,
            "cases": [{**c, "fits": fits(c, hw), "installed": None if installed is None else
                       any(same_model(n, c["model"]) for n in installed)} for c in cs]}
