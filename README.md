# AccessPilot

**Read-only identity and access governance platform detecting dormant privileged accounts, SoD conflicts, and access review workflows.**

[![CI](https://github.com/ashish1207kh/AccessPilot/actions/workflows/ci.yml/badge.svg)](https://github.com/ashish1207kh/AccessPilot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Quick Start

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

## Testing

```bash
pip install -r requirements-dev.txt
pytest -v
```

## License
MIT — Maintained by **Ashish Nanda** ([ashish1207kh](https://github.com/ashish1207kh)).
