"""Turn raw findings of many fuzzing runs into the results table. Pure functions."""

from __future__ import annotations

from dataclasses import dataclass, field
from statistics import median


@dataclass
class Run:
    variant: str
    engine: str
    trial: int
    seconds: int
    execs_per_sec: float = 0.0
    edges: int = 0
    # bug label -> seconds until the first input that triggers it
    first_hit: dict[str, float] = field(default_factory=dict)


def public_view(run: Run) -> Run:
    """Findings in the current upstream release may be unreported bugs: keep
    only their number, never the labels (coordinated disclosure)."""
    if run.variant != "current" or not run.first_hit:
        return run
    hidden = {f"withheld-{i}": t for i, t in enumerate(sorted(run.first_hit.values()), 1)}
    return Run(run.variant, run.engine, run.trial, run.seconds, run.execs_per_sec,
               run.edges, hidden)


def table(runs: list[Run]) -> str:
    """Markdown table: one row per variant, engine and bug."""
    groups: dict[tuple[str, str], list[Run]] = {}
    for run in runs:
        groups.setdefault((run.variant, run.engine), []).append(run)
    lines = ["| Build | Engine | execs/s (median) | Bug | Found in | Time to find (median, s) |",
             "|---|---|---|---|---|---|"]
    for (variant, engine), group in sorted(groups.items()):
        speed = f"{median(r.execs_per_sec for r in group):.0f}"
        labels = sorted({label for r in group for label in r.first_hit})
        for label in labels or ["(nothing)"]:
            times = [r.first_hit[label] for r in group if label in r.first_hit]
            found = f"{len(times)}/{len(group)}" if times else "–"
            when = f"{median(times):.1f}" if times else "–"
            lines.append(f"| {variant} | {engine} | {speed} | {label} | {found} | {when} |")
    return "\n".join(lines) + "\n"
