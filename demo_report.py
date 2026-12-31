"""A synthetic-only report demo. No collection, execution or verdicts."""

BASELINE = {"E1 fixture-start", "E2 fixture-ready"}
BRANCHES = {
    "Control": BASELINE,
    "Install": BASELINE | {"E3 setup-marker"},
    "Runtime": BASELINE | {"E4 runtime-marker"},
    "Version diff": BASELINE | {"E5 version-marker"},
}

def compare(events, baseline):
    """Return shared, added and missing labels as sets."""
    return events & baseline, events - baseline, baseline - events

def labels(values):
    return ", ".join(sorted(values)) if values else "-"

def main():
    print("# LureBox - synthetic-only demonstration")
    print("\nAll labels are invented; this is not a collected run or verdict.")
    print("\n| Branch | Shared count | Added labels | Missing baseline |")
    print("| --- | ---: | --- | --- |")
    for name, events in BRANCHES.items():
        shared, added, missing = compare(events, BASELINE)
        print(f"| {name} | {len(shared)} | {labels(added)} | {labels(missing)} |")
    print("\nA difference alone is not a finding; context and evidence are required.")
    print("Collection, tracing, containment and performance are not demonstrated.")

if __name__ == "__main__":
    main()
