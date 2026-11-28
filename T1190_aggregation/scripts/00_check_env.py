"""Report what this machine can run. Changes nothing."""
import importlib, platform, shutil, subprocess, sys

def ok(name, detail=""):
    print(f"  OK      {name}{(' - ' + detail) if detail else ''}")

def missing(name, how=""):
    print(f"  MISSING {name}{(' - ' + how) if how else ''}")

print(f"python  {sys.version.split()[0]}  ({platform.platform()})")
print(f"cpus    {__import__('os').cpu_count()}")
try:
    with open("/proc/meminfo") as f:
        kb = int(f.readline().split()[1])
    print(f"memory  {kb/1048576:.1f} GiB total")
except Exception:
    pass
du = shutil.disk_usage(".")
print(f"disk    {du.free/2**30:.1f} GiB free here")

print("\npackages")
for m, hint in [("tokenizers", "pip install tokenizers"),
                ("sklearn", "pip install scikit-learn"),
                ("numpy", "pip install numpy"),
                ("scipy", "pip install scipy"),
                ("torch", "optional, only for --model transformer")]:
    try:
        mod = importlib.import_module(m)
        ok(m, getattr(mod, "__version__", ""))
    except ImportError:
        missing(m, hint)

print("\ngit")
print("  " + (shutil.which("git") or "MISSING - needed by 01_fetch_corpus.py"))

print("\naccelerator")
try:
    import torch
    print(f"  torch {torch.__version__}")
    xpu = getattr(torch, "xpu", None)
    if xpu is not None and xpu.is_available():
        ok("torch.xpu (Intel GPU)", torch.xpu.get_device_name(0))
    else:
        missing("torch.xpu", "Intel GPU not visible to torch")
    if torch.cuda.is_available():
        ok("torch.cuda", torch.cuda.get_device_name(0))
except ImportError:
    print("  torch not installed - the linear model does not need it")

print("\nverdict: the linear scorer needs tokenizers + scikit-learn + numpy + scipy only.")
