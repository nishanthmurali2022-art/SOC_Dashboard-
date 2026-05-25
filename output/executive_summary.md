# Executive Summary

## Overview

The SecOps Alert Triage Dashboard reviewed 12 synthetic alerts across SSH authentication, web access, and process/security log sources. The dataset contains 3 critical alerts and 6 high severity alerts.

## Key Risks

- A source IP associated with repeated SSH failures later shows reverse-shell style execution behavior.
- Web reconnaissance and sensitive path probing appear from the same source IP.
- SSH brute force, privileged user targeting, and username enumeration indicate possible credential attack activity.
- Some alerts are suppressed due to allowlist context, but they remain visible for transparency.

## Top Alert Themes

- Credential Access using brute-force-style behavior
- Reconnaissance through active web scanning
- Execution activity involving suspicious command lines

## Recommended Next Steps

1. Validate the critical incident involving `198.51.100.77`.
2. Review exposed web paths and confirm sensitive files are not publicly accessible.
3. Tune low-severity noise using false positive review data and allowlist entries.
4. Improve process logging with parent process, hashes, and endpoint identifiers.
5. Continue mapping detections to MITRE ATT&CK to communicate coverage and gaps.
