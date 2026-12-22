# Contributing

Thank you for helping improve ContextPermit.

## Setup

Requires Python 3.11+.

    git clone https://github.com/aliamini51300-maker/ContextPermit.git
    cd ContextPermit
    python -m venv .venv
    python -m pip install -e ".[dev]"
    pytest
    ruff check .
    mypy src

## Pull requests

1. Discuss substantial changes in an issue first.
2. Keep pull requests focused and document behavior changes.
3. Add tests, including negative tests for security-sensitive behavior.
4. Run tests, lint, and type checks.
5. Explain security and compatibility implications.

Never weaken tenant isolation or default-deny behavior merely to make a test pass.
