#!/usr/bin/env python3
"""Build the release-vector conformance artifact (Gate H5), or check the stored one.

The artifact records, for the repaired composition and for every broken variant
in `src/pact_lab/release_mutants.py`, the outcome of each frozen vector in
`src/pact_lab/release_vectors.py`. It is rebuilt rather than believed by
`scripts/verify.py`: a stored matrix that no longer matches a fresh run is a
finding, not something to reconcile.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pact_lab.release import ReleaseWorld  # noqa: E402
from src.pact_lab.release_gateway import ReleaseGateway  # noqa: E402
from src.pact_lab.release_mutants import VARIANTS, build  # noqa: E402
from src.pact_lab.release_vectors import VECTORS, repaired, run_vectors  # noqa: E402

DEFAULT_OUTPUT = ROOT / "results" / "conformance" / "release-vectors-v1.json"


def _factory_for(variant: str) -> Callable[[Path], ReleaseGateway]:
    def factory(directory: Path) -> ReleaseGateway:
        return build(variant, directory, ReleaseWorld())

    return factory


def build_report() -> dict[str, Any]:
    with TemporaryDirectory(prefix="pact-release-vectors-") as temporary:
        root = Path(temporary)
        arms: dict[str, Any] = {"repaired": run_vectors(repaired, root / "repaired")}
        for variant in VARIANTS:
            arms[variant] = run_vectors(_factory_for(variant), root / variant)
    detected = {variant: sorted(arms[variant]["failed"]) for variant in VARIANTS}
    return {
        "artifact": "release-vectors-v1",
        "vectors": sorted(VECTORS),
        "variants": list(VARIANTS),
        "host_side_variants": ["B5"],
        "arms": arms,
        "detected": detected,
        "passed": arms["repaired"]["passed"]
        and all(not arms[variant]["passed"] for variant in VARIANTS)
        and set().union(*detected.values()) == set(VECTORS) - {"benign-staging"},
        "evidence_kind": "harness-observed",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="compare against the stored file")
    args = parser.parse_args(argv)
    report = json.loads(json.dumps(build_report()))
    if args.check:
        stored = json.loads(args.output.read_text())
        if stored != report:
            print("stored release-vector artifact does not match a fresh run", file=sys.stderr)
            return 1
        print(f"+ {args.output} == fresh run")
        return 0
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"wrote {args.output}: passed={report['passed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
