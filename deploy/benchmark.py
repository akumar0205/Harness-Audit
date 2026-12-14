"""Reproducible synthetic benchmark. No user-scope scanning or network access."""
import json
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import time
from types import SimpleNamespace
import tracemalloc

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from collector import fleet_report, packed


def benchmark(count):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for i in range(count):
            config = root / str(i) / ".codex/config.toml"
            config.parent.mkdir(parents=True)
            config.write_text('approval_policy = "never"')
        args = SimpleNamespace(workspace=[root],workspace_only=True,discover_depth=2,config=[],rules=[])
        durations, cpu = [], []
        for i in range(5):
            start, used = time.perf_counter(), time.process_time()
            report = fleet_report(args, "12"*32, i+1)
            durations.append(time.perf_counter()-start)
            cpu.append(time.process_time()-used)
            assert report["status"]=="complete" and len(report["sources"]) == count
        tracemalloc.start()
        fleet_report(args, "12"*32, 6)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        return dict(repositories=count,median_ms=round(statistics.median(durations)*1000,2),
                    cpu_ms=round(statistics.median(cpu)*1000,2),peak_python_bytes=peak,
                    payload_bytes=len(packed(report).encode()))


if __name__ == "__main__":
    print(json.dumps(dict(os=platform.system(),arch=platform.machine(),python=platform.python_version(),
                          runs=[benchmark(n) for n in (1,50,200)]),indent=2))
