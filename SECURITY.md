# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

## Reporting a vulnerability

If you find a security issue in this repository, please report it by opening a GitHub issue with the label `security`, or by contacting the repository owner through GitHub. Do not include exploit code for a live system, and do not test the tools against systems you do not own or have explicit permission to test.

## Scope and design notes

- These are **defensive** tools. They read files and logs, classify data, and generate reports. They do not scan networks, exploit systems, or modify production state (the file integrity tool writes only its own baseline files).
- The tools use only the Python standard library. There are no third-party dependencies in the tools themselves, which keeps the supply-chain surface minimal.
- No credentials, tokens, or API keys are stored in this repository. External IP enrichment is an opt-in code hook with no bundled provider.
- Private IP addresses are never transmitted to external services: `enrich_with_provider` raises `ValueError` for private, loopback, link-local, reserved, and multicast addresses.
- Sample data is synthetic. All sample IPs are RFC 5737 documentation addresses; all sample domains are fictional.
- The file integrity baseline is protected by a companion SHA-256 digest file; a tampered baseline is rejected rather than trusted.
- Secrets scanning and Dependabot should be enabled on the GitHub repository after publication (see README section 18).
