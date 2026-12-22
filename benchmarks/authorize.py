"""Reproducible microbenchmark for policy evaluation.

Run from the repository root:
    python benchmarks/authorize.py --policies 100 --iterations 10000

This measures the in-process engine only; it excludes network, database, audit
storage, retrieval, model inference, and host identity resolution.
"""
from __future__ import annotations

import argparse
import json
from time import perf_counter

from contextpermit import Action, AuthorizationEngine, Policy, Principal, Resource


def run(policy_count: int, iterations: int) -> dict[str, int | float]:
    policies = [
        Policy(
            id=f"policy-{index:06d}",
            effect="allow",
            actions=frozenset({"document:read"}),
            resource_types=frozenset({"document"}),
            required_roles=frozenset({"reader"}),
        )
        for index in range(policy_count)
    ]
    engine = AuthorizationEngine(policies)
    principal = Principal("benchmark-user", "benchmark-tenant", roles=frozenset({"reader"}))
    resource = Resource("benchmark-document", "document", "benchmark-tenant")
    action = Action("document:read")

    started = perf_counter()
    for _ in range(iterations):
        decision = engine.authorize(principal=principal, action=action, resource=resource)
        if not decision.allowed:
            raise RuntimeError("benchmark policy unexpectedly denied access")
    elapsed = perf_counter() - started
    return {
        "policy_count": policy_count,
        "iterations": iterations,
        "elapsed_seconds": round(elapsed, 6),
        "authorizations_per_second": round(iterations / elapsed, 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark ContextPermit policy evaluation.")
    parser.add_argument("--policies", type=int, default=100)
    parser.add_argument("--iterations", type=int, default=10_000)
    args = parser.parse_args()
    if args.policies < 1 or args.iterations < 1:
        parser.error("--policies and --iterations must both be positive")
    print(json.dumps(run(args.policies, args.iterations), indent=2))


if __name__ == "__main__":
    main()
