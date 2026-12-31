"""Synthetic-only count comparison; no input or collection."""
from collections import Counter

BASELINE = ("E1 fixture-start", "E2 fixture-ready", "E2 fixture-ready")
BRANCHES = {
    "Control": BASELINE,
    "Install": BASELINE + ("E3 setup-marker", "E3 setup-marker"),
    "Runtime": ("E1 fixture-start", "E2 fixture-ready", "E4 runtime-marker"),
}

def compare_counts(events, baseline):
    observed = Counter(events)
    reference = Counter(baseline)
    return observed & reference, observed - reference, reference - observed

def labels(counts):
    return ", ".join(f"{key} x{counts[key]}" for key in sorted(counts)) or "-"

def render():
    lines = [
        "# Synthetic count comparison",
        "",
        "All events are invented; this is not collected evidence or a verdict.",
        "",
        "| Branch | Shared | Added | Missing |",
        "| --- | --- | --- | --- |",
    ]
    for branch, events in BRANCHES.items():
        shared, added, missing = compare_counts(events, BASELINE)
        lines.append(f"| {branch} | {labels(shared)} | {labels(added)} | {labels(missing)} |")
    lines.extend(("", "Counts do not establish order, causality, containment or safety."))
    return "\n".join(lines)

if __name__ == "__main__":
    print(render())
