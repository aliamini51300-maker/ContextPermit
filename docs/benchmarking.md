# Benchmarking

Run the in-process authorization microbenchmark from the repository root:

```bash
python benchmarks/authorize.py --policies 100 --iterations 10000
```

The script reports elapsed wall-clock time and authorization decisions per
second as JSON. It can be used to compare changes on the same machine and
Python build. For a useful comparison, keep the Python version, CPU power
state, policy shape, iteration count, and background load consistent; run
multiple trials and compare medians.

The harness measures only in-memory policy matching. It intentionally excludes
network calls, database refresh/persistence, audit sinks, identity resolution,
retrieval, tool execution, and model inference. Its output is not a production
capacity claim or a substitute for workload-specific load testing.
