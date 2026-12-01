# Log Format

The log analyzer reads **JSON Lines (JSONL)**: one JSON object per line, UTF-8 encoded.

## Record schema

| Field | Type | Required | Description |
|---|---|---|---|
| `timestamp` | string, ISO 8601 | yes (for detection) | e.g. `2026-11-30T08:00:00Z`. A trailing `Z` or an explicit offset is accepted; naive timestamps are treated as UTC. |
| `event` | string | yes | `auth_success` or `auth_failure`. Any other value is counted in `event_counts` but ignored by detection. |
| `username` | string | yes (for detection) | Account that attempted authentication. |
| `source_ip` | string | yes (for detection) | Source IP of the attempt. |
| `destination` | string | no | Target system, e.g. `vpn-gw-01`. |
| `auth_method` | string | no | e.g. `password`, `mfa-push`, `certificate`. |

## Example

```json
{"timestamp": "2026-11-30T08:00:00Z", "event": "auth_failure", "username": "jdoe", "source_ip": "203.0.113.10", "destination": "vpn-gw-01", "auth_method": "password"}
{"timestamp": "2026-11-30T09:00:00Z", "event": "auth_success", "username": "asmith", "source_ip": "192.0.2.5", "destination": "vpn-gw-01", "auth_method": "mfa-push"}
```

## Behaviour notes

- Blank lines are skipped silently.
- A line that is not valid JSON, or not a JSON object, is counted as `malformed_lines`, logged as a warning, and skipped — it never aborts the analysis.
- A record with an unparsable timestamp is still counted, but excluded from time-window detection.
- Detection is a sliding window: `threshold` failures for the same username (or the same source IP) within `window_minutes` minutes. Defaults: threshold 5, window 10 minutes.
- `off_hours_login` uses UTC business hours 06:00–22:00 by default (see `detect_unusual_auth` in code for the parameter).
- All sample IPs in `samples/sample.log.jsonl` are RFC 5737 documentation addresses (`203.0.113.0/24`, `192.0.2.0/24`, `198.51.100.0/24`) — synthetic, not real hosts.
