# Contributing to Code Health Bot

Contributions, bug reports, and feature ideas are welcome!

## Development Setup

### Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,api,yaml]"
python3 -m pytest tests/ -v
```

### Windows
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev,api,windows,yaml]"
python -m pytest tests/ -v
```

## Pull Request Guidelines

- Keep core functionality zero-dependency (standard library only).
- Ensure all tests pass on both Linux and Windows.
- Add unit tests under `tests/` for any new analyzer rules or fixes.
- Keep pull requests focused and clearly described.
