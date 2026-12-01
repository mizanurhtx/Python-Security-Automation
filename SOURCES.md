# Sources

Verification date: **2026-12-01**. Every technical claim in this project traces to one of the sources below.

| Source | Publisher | URL | Section | What it supports |
|---|---|---|---|---|
| Python 3.12 documentation — `hashlib` | Python Software Foundation | https://docs.python.org/3/library/hashlib.html | hashlib module | SHA-256 via `hashlib.sha256()`, chunked update |
| Python 3.12 documentation — `ipaddress` | Python Software Foundation | https://docs.python.org/3/library/ipaddress.html | ipaddress module | IPv4/IPv6 validation and `is_private` / `is_global` / `is_loopback` / `is_link_local` / `is_multicast` / `is_reserved` properties |
| Python 3.12 documentation — `pathlib` | Python Software Foundation | https://docs.python.org/3/library/pathlib.html | pathlib | Filesystem paths used throughout the tools |
| Python 3.12 documentation — `argparse` | Python Software Foundation | https://docs.python.org/3/library/argparse.html | argparse | CLI argument parsing |
| PEP 8 — Style Guide for Python Code | Python Software Foundation | https://peps.python.org/pep-0008/ | Full document | Code style (line length, naming, docstrings) |
| PEP 484 — Type Hints | Python Software Foundation | https://peps.python.org/pep-0484/ | Full document | Type annotations used in all modules |
| pytest documentation | pytest development team | https://docs.pytest.org/en/stable/ | Usage and fixtures | Test framework, `tmp_path` and `capsys` fixtures |
| Ruff documentation | Astral | https://docs.astral.sh/ruff/ | Linter rules | Lint configuration in `pyproject.toml` |
| Bandit documentation | PyCQA | https://bandit.readthedocs.io/ | Usage | Static security scanning of `src/` |
| NIST SP 800-61 Rev. 3 — Incident Handling Guide | NIST | https://csrc.nist.gov/pubs/sp/800/61/r3/final | Incident handling phases | Playbook structure referenced by the report generator's containment/recommendation fields |
| MITRE ATT&CK Enterprise | MITRE | https://attack.mitre.org/ | Techniques T1110 (Brute Force), T1078 (Valid Accounts) | Threat context for the log analyzer's brute-force detection |
| RFC 5737 — IPv4 Address Blocks Reserved for Documentation | IETF | https://www.rfc-editor.org/rfc/rfc5737 | Section 3 | Synthetic IPs used in samples (`203.0.113.0/24`, `192.0.2.0/24`, `198.51.100.0/24`) |
| RFC 1918 — Address Allocation for Private Internets | IETF | https://www.rfc-editor.org/rfc/rfc1918 | Section 3 | Private address ranges classified by `ip_reputation` |
| OWASP ASVS 4.0 | OWASP | https://owasp.org/www-project-application-security-verification-standard/ | V5 (validation), V7 (logging) | Input validation and logging practices applied in the tools |
