# SSH Brute-Force Incident Report

## Executive Summary

Multiple failed SSH login attempts were observed against host `web01` on May 22. The strongest signal came from source IP `8.8.8.8`, which attempted several usernames in a short period, including `admin`, `test`, `root`, `oracle`, and `postgres`.

## Timeline

| Time | Event |
| --- | --- |
| 08:14:01 | Failed SSH login for invalid user `admin` from `8.8.8.8` |
| 08:14:04 | Repeated failed SSH login for invalid user `admin` from `8.8.8.8` |
| 08:14:08 | Failed SSH login for invalid user `test` from `8.8.8.8` |
| 08:14:11 | Failed SSH login for `root` from `8.8.8.8` |
| 08:14:15 | Failed SSH login for invalid user `oracle` from `8.8.8.8` |
| 08:14:19 | Failed SSH login for invalid user `postgres` from `8.8.8.8` |
| 08:14:24-08:14:53 | Continued failed SSH attempts from `8.8.8.8`, reaching High severity |
| 08:26:42-08:29:12 | Multiple failed SSH attempts from `1.1.1.1`, reaching Medium severity |
| 08:31:09-08:34:18 | Lower-volume failed SSH attempts from `9.9.9.9` |

## Initial Assessment

The activity is consistent with SSH brute-force or credential-spraying behavior. The attempted usernames include default, privileged, and service-account-style names commonly targeted by automated tooling.

## Impact

No successful login from the suspicious source IPs was observed in the sample log. A legitimate login for user `deploy` from `208.67.222.222` occurred after the first burst of failed attempts and should be validated against expected administrative activity.

## IP Enrichment

Optional IP enrichment can be generated with IPinfo by running the parser with `--enrich`. If enrichment is unavailable, the parser safely records `Unknown` values.

| Source IP | Country | Region | City | Org | Loc |
| --- | --- | --- | --- | --- | --- |
| `8.8.8.8` | US | California | Mountain View | AS15169 Google LLC | 37.4056,-122.0775 |
| `1.1.1.1` | AU | Queensland | Brisbane | AS13335 Cloudflare, Inc. | -27.4679,153.0281 |
| `9.9.9.9` | US | Virginia | Ashburn | AS19281 Quad9 | 39.0437,-77.4875 |

IP geolocation is approximate and should not be treated as exact physical location evidence.

## Recommended Response

1. Confirm whether `208.67.222.222` is an expected administrative source.
2. Block or rate-limit SSH attempts from high-volume sources if not already handled by perimeter controls.
3. Review `/var/log/auth.log` or equivalent for a wider time window.
4. Verify that root SSH login is disabled.
5. Ensure MFA, SSH keys, or strong password policy controls are enforced.
6. Tune alerting for repeated failed SSH attempts from a single source within a short window.

## Detection Logic

Use the Sigma rule in `detections/failed_ssh_login_sigma.yml` as a starting point. A production SIEM implementation should aggregate events by source IP and alert when the count exceeds the local threshold within the defined timeframe.

## Evidence

Primary evidence is available in `logs/sample_auth.log`. Parsed CSV output can be generated with:

```bash
python3 automation/ssh_failed_login_parser.py logs/sample_auth.log
```

Parsed CSV output with optional IP enrichment can be generated with:

```bash
python3 automation/ssh_failed_login_parser.py logs/sample_auth.log --enrich
```
