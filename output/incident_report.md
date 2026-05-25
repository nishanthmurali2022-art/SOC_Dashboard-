# SOC Analyst Report

## Executive Summary

The sample alert set contains SSH authentication and web access detections from May 22, 2026. The highest risk activity is a successful SSH login after repeated failures from `198.51.100.77` and a combined web reconnaissance plus sensitive-path probing pattern from `192.0.2.99`.

## Key Findings

- `198.51.100.77` generated repeated failed SSH attempts against `devops`, followed by an accepted login.
- `203.0.113.10` generated a high-volume SSH brute-force pattern.
- `192.0.2.44` targeted privileged or service-style SSH usernames.
- `203.0.113.55` attempted many different usernames, consistent with username enumeration.
- `192.0.2.99` generated both high 404 volume and sensitive web path probes.
- `198.51.100.91` requested sensitive web paths including `/.env`, `/wp-admin`, `/phpmyadmin`, and `/.git/config`.

## Recommended Actions

1. Validate whether the accepted `devops` login from `198.51.100.77` was authorized.
2. Review SSH access controls, MFA coverage, and root login settings.
3. Block or rate-limit high-volume suspicious sources at the edge where appropriate.
4. Review web server controls for sensitive files and administrative paths.
5. Tune alert thresholds using this sample dataset before applying logic to production logs.

## Notes

This report is based on synthetic sample logs only. IP geolocation enrichment, when enabled, is approximate and should not be treated as exact physical location evidence.
