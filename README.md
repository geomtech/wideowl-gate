# wideowl-gate

`wideowl-gate` fails a CI pipeline when a release breaks the vulnerability policy you commit in
`.wideowl.yaml`. It reads your WideOwl findings through the REST API with a read-only API key, and
never writes anything.

A passing gate means the release met **your** thresholds when it was evaluated. It is not a
conformity assessment and does not show compliance with Regulation (EU) 2024/2847 (Cyber
Resilience Act).

## Policy rules

| Rule | Fails when | Configured by |
|---|---|---|
| Severity threshold | An actionable open finding has a CVSS rating at or above the threshold | `gate.fail_on.severity` (default `high`), `unknown_severity` |
| Exploitation signal | A finding is listed in CISA KEV, or your organization recorded that it is actively exploited | `gate.fail_on.exploitation`: `signal` (default), `determined` (your determination only) or `off` |
| Overdue fix | An actionable finding is past its remediation due date | `gate.fail_on.overdue` (default `true`) |
| Missing VEX triage | An actionable finding is still `under_investigation` N days after detection | `gate.fail_on.untriaged_after_days` (default off) |
| No SBOM | The release has no SBOM, so nothing could be evaluated | always on |

A CISA KEV listing is a signal that a vulnerability is exploited somewhere, not evidence that your
product is exploited. Record your own determination on the finding in WideOwl. If a vulnerability
in your product is actively exploited, Article 14(1) of the CRA requires a notification. The gate
reports unassessed exploitation signals but notifies no one.

**Actionable** findings are open findings, minus those with a VEX status of `not_affected` or `fixed`
and those with an approved, unexpired risk acceptance. A risk acceptance does not waive the
exploitation rule unless `risk_acceptance_waives_exploitation: true`. The file has no ignore list.
Exceptions are VEX statements and risk acceptances recorded in WideOwl, where they are justified,
approved, time-limited and audited.

## `.wideowl.yaml`

```yaml
# yaml-language-server: $schema=https://wideowl.com/schemas/wideowl-v1.schema.json
version: 1
organization: 6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b   # Organization → API keys
product: 7a9e0b1c-2d3e-4f50-9a1b-2c3d4e5f6a7b        # in the product's URL
api_url: https://wideowl.com/api
gate:
  fail_on:
    severity: high              # critical | high | medium | low | off
    unknown_severity: false
    exploitation: signal        # signal | determined | off
    overdue: true
    untriaged_after_days: 14    # null = off
  risk_acceptance_waives_exploitation: false
  wait_for_matching: 5m
```

`wideowl-gate init --org <id> --product <id>` prints this file, `wideowl-gate validate` checks it
and `wideowl-gate schema` prints the [JSON Schema](https://wideowl.com/schemas/wideowl-v1.schema.json).
The file holds no secrets. Unknown keys are refused, and a file containing a WideOwl API key, even in
a comment, is refused with an instruction to revoke the key.

## GitHub Actions

Run the gate after the SBOM upload, which waits until the SBOM is processed.

```yaml
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      # ... generate and upload the SBOM for this release ...
      - uses: geomtech/wideowl-gate@v0
        with:
          api-key: ${{ secrets.WIDEOWL_API_KEY }}
          # release-version defaults to the tag name without a leading "v"
```

Outputs: `result` (`pass`, `fail`, `error`), `exit-code`, `violations`. Violations appear as error
annotations and in the job summary.

## Any CI system

```sh
export WIDEOWL_API_KEY=...   # data:read scope, from a CI secret
wideowl-gate --release-version "$VERSION"
```

Environment: `WIDEOWL_API_KEY` (required), `WIDEOWL_API_URL`, `WIDEOWL_RELEASE_VERSION`,
`WIDEOWL_RELEASE_ID`. Flags: `--config`, `--release-version`, `--release-id`, `--api-url`,
`--format text|json`, `--timeout` (default 15m).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every rule passed |
| 1 | Policy failure: at least one violation, or no SBOM |
| 2 | Invalid configuration, flag or environment |
| 3 | API error: authentication, missing `data:read` scope, unknown organization, product or release, server or network failure (after retries) |
| 4 | Timeout: vulnerability matching did not finish within `wait_for_matching`, or the run hit `--timeout` |

## Verifying a download

The GitHub Action checks each archive against `checksums.txt`. Releases also carry a keyless
[Sigstore](https://www.sigstore.dev/) signature of that file, made by this repository's release
workflow:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/geomtech/wideowl-gate/\.github/workflows/release\.yml@refs/(heads/main|tags/v[0-9.]+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
```

## Development

This repository is exported from the WideOwl application repository, where the gate is tested
against the full API (`scripts/export-gate.sh`). Changes made here directly are overwritten by
the next export.

Copyright 2026 GeomTech. Licensed under the [Apache License 2.0](LICENSE).
