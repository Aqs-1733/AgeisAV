# Sysmon offline coverage implementation plan

**Goal:** Expand semi-automatic Sysmon log review with original, reviewable behavior rules and correct event routing.

**Architecture:** Keep the bounded XML/JSON worker, authenticated upload API and independent behavior store. Add explicit Windows logsource-to-Sysmon mappings and per-rule provenance; keep missing telemetry distinct from negative evidence. No malware execution or static verdict changes.

**Tech stack:** Python, PyYAML, FastAPI, Next.js/TypeScript, pytest.

## Scope and choices

Adding only process rules would leave registry and file telemetry unused. A full Sigma backend or EVTX dependency would substantially expand parsing scope. Implement the existing string/Boolean subset for process_creation (1), registry_set (13), and file_event (11), with twelve original experimental rules plus the two preserved upstream rules.

## Tasks

1. Extend backend/aegisav/behavior.py: event routing, applicable-event coverage, rule provenance/status/tags/false positives; reject unsupported logsources even for empty inputs. Preserve three-valued conditions and original asset verification.
2. Add twelve rules under rules/sigma, with MIT license, per-entry origin/license/source and SHA-256 in manifest.json. Conditions cover suspicious process commands, autoruns, Winlogon changes and executable/script startup writes. State that course-sample validation is pending.
3. Extend backend/tests with positive, negative and missing-field cases for every new rule; verify event/provider routing, XML path, asset tampering and unsupported source handling. Exercise the real upload API and bounded CLI. Preserve the original eight-case course demo by checking its two historical rules explicitly.
4. Update frontend rule evidence to display actual provenance, applicability and coverage rather than labelling every rule SigmaHQ. Old persisted reports remain readable through optional fields.
5. Update README and behavior/user/course docs with current coverage, a harmless import fixture, the manual XML export workflow and limitations. Historical results stay identified as historical; portable ZIPs remain unchanged.
6. Run focused backend regressions and frontend typecheck/build where dependencies are available. Record actual results and any environment limitations; synthetic tests do not establish malware recall or FPR.

## Acceptance

Every bundled rule validates; only the mapped Sysmon event/provider can match it. Registry-only and file-only inputs can produce signals. Missing fields remain unknown, no applicable events remain not_observed, and raw commands are never executed. New and historical rules retain separate provenance and licenses.

## Completed validation (2026-12-01)

- Windows CPython 3.12.16 with requirements-win-py312.txt: 59 focused tests passed across behavior, coverage, API, CLI and historical course demo. One existing AnyIO deprecation warning.
- Frontend TypeScript check and static production build passed. Existing Next.js 16.4.0 dependency emitted a security advisory warning; dependencies were not upgraded.
- Rules remain experimental/synthetic-validated. Course malware/log recall, real benign-log FPR, full regression and browser interaction acceptance were not measured here. Existing portable ZIPs were not rebuilt; the public source manifest is refreshed when publishing these source changes.
