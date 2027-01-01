"""Run all fuzzing trials (memory-capped), classify what they found, write results/."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

from classify import classify
from dictionary import write_dictionary
from emu import Target, load_image
from report import Run, public_view, table
from seeds import main as write_seeds

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "build" / "runs"
SEEDS = ROOT / "build" / "seeds"
MEMORY_MAX = "2G"
ENGINES = {"known": ("emu", "emu-crashonly", "host-asan"),
           "planted": ("emu", "emu-crashonly", "host-asan"),
           "current": ("emu", "host-asan")}
# Without this, ASan's stack unwinder can itself segfault after a call through a
# wild pointer, and libFuzzer then loses the input that caused it.
HOST_ENV = dict(os.environ, ASAN_OPTIONS="fast_unwind_on_fatal=1")


def capped(command: list[str]) -> list[str]:
    return ["systemd-run", "--user", "--scope", "-q", "-p", f"MemoryMax={MEMORY_MAX}",
            "-p", "MemorySwapMax=0", "--"] + command


def run_afl(run: Run, out: Path, seeds: Path, dictionary: Path | None, mutator: bool) -> list[tuple[float, Path]]:
    oracles = "none" if run.engine == "emu-crashonly" else "all"
    env = dict(os.environ, AFL_NO_UI="1", AFL_SKIP_CPUFREQ="1", AFL_NO_AFFINITY="1",
               AFL_SKIP_BIN_CHECK="1", AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1")
    if mutator:
        env["AFL_CUSTOM_MUTATOR_LIBRARY"] = str(ROOT / "build/adu_mutator.so")
    command = [str(ROOT / "third_party/AFLplusplus/afl-fuzz"), "-U", "-m", "none",
               "-t", "2000", "-G", "1024", "-V", str(run.seconds), "-s", str(run.trial),
               "-i", str(seeds), "-o", str(out / "afl"),
               *(["-x", str(dictionary)] if dictionary else []), "--",
               str(ROOT / ".venv/bin/python"), str(ROOT / "harness/fuzz.py"),
               str(ROOT / "build" / run.variant), oracles, "@@"]
    with (out / "log").open("w") as log:
        subprocess.run(capped(command), env=env, stdout=log, stderr=log, check=True)
    base = out / "afl" / "default"
    stats = dict(re.findall(r"^(\w+)\s*:\s*(.+)$", (base / "fuzzer_stats").read_text(), re.M))
    run.execs_per_sec = float(stats["execs_per_sec"])
    run.edges = int(stats["edges_found"])
    hits = []
    for path in (base / "crashes").glob("id:*"):
        millis = re.search(r",time:(\d+)", path.name)
        hits.append((int(millis.group(1)) / 1000, path))
    return hits


def run_libfuzzer(run: Run, out: Path, seeds: Path, dictionary: Path | None, mutator: bool) -> list[tuple[float, Path]]:
    corpus, crashes = out / "corpus", out / "crashes"
    corpus.mkdir()
    crashes.mkdir()
    binary = "host-adu" if mutator else "host"
    command = [str(ROOT / "build" / run.variant / binary), "-fork=1", "-ignore_crashes=1",
               f"-max_total_time={run.seconds}", "-max_len=1024", f"-seed={run.trial}",
               "-rss_limit_mb=1024", f"-artifact_prefix={crashes}/",
               *([f"-dict={dictionary}"] if dictionary else []), str(corpus), str(seeds)]
    start = time.time()
    with (out / "log").open("w") as log:
        subprocess.run(capped(command), env=HOST_ENV, stdout=log, stderr=log, cwd=out)
    text = (out / "log").read_text(errors="replace")
    stats = re.findall(r"^#(\d+): cov: (\d+) .*?exec/s:? (\d+)", text, re.M)
    if not stats:
        raise RuntimeError(f"no libFuzzer statistics in {out / 'log'}")
    run.execs_per_sec = float(stats[-1][0]) / run.seconds
    run.edges = int(stats[-1][1])
    return [(p.stat().st_mtime - start, p) for p in crashes.iterdir()]


def host_summary(variant: str, path: Path) -> str:
    done = subprocess.run(capped([str(ROOT / "build" / variant / "host"), str(path)]),
                          env=HOST_ENV, capture_output=True, text=True, errors="replace")
    found = re.search(r"SUMMARY: (.*)", done.stderr)
    return found.group(1) if found else f"exit {done.returncode}"


def one(run: Run, name: str, tuned: bool, mutator: bool) -> Run:
    out = WORK / name / f"{run.variant}-{run.engine}-{run.trial}"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    dictionary = None
    if tuned:
        dictionary = out / "compare.dict"
        write_dictionary(ROOT / "build" / run.variant / "fw.elf", dictionary)
    fuzzer = run_libfuzzer if run.engine == "host-asan" else run_afl
    hits = fuzzer(run, out, SEEDS / name, dictionary, mutator)
    target = Target(load_image(ROOT / "build" / run.variant))
    for seconds, path in sorted(hits):
        label = classify(target.run(path.read_bytes()))
        if label is None:
            if run.engine != "host-asan":
                label = "does not reproduce"
            else:
                label = "host only: " + host_summary(run.variant, path)
        if label not in run.first_hit:
            run.first_hit[label] = round(seconds, 1)
            shutil.copy(path, out / f"first-{len(run.first_hit)}.bin")
    (out / "findings.json").write_text(json.dumps(asdict(run), indent=1))
    print(f"done {out.name}: {len(run.first_hit)} distinct", flush=True)
    return run


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--variants", nargs="+", default=list(ENGINES))
    parser.add_argument("--name", default="campaign", help="name of the result files")
    parser.add_argument("--tuned", action="store_true",
                        help="add a session seed and a dictionary of compare constants")
    parser.add_argument("--mutator", action="store_true",
                        help="add the request-level mutator (planted build only)")
    args = parser.parse_args()
    if args.mutator and args.variants != ["planted"]:
        parser.error("--mutator needs --variants planted")

    write_seeds(SEEDS / args.name, args.tuned)
    runs = [Run(v, e, t, args.seconds) for v in args.variants for e in ENGINES[v]
            for t in range(1, args.trials + 1)]
    with ThreadPoolExecutor(args.jobs) as pool:
        done = list(pool.map(lambda run: one(run, args.name, args.tuned, args.mutator), runs))

    public = [public_view(r) for r in done]
    results = ROOT / "results"
    results.mkdir(exist_ok=True)
    (results / f"{args.name}.json").write_text(json.dumps([asdict(r) for r in public], indent=1) + "\n")
    (results / f"{args.name}.md").write_text(table(public))
    print(table(public))


if __name__ == "__main__":
    main()
