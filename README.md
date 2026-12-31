# wideowl-gate

`wideowl-gate` fails a CI pipeline when a release breaks the vulnerability and licence policy you
commit in `.wideowl.yaml`, and tells the developer what to change: the fixed version, the upgrade
command for the repository's package manager, and the direct dependency that pulls a vulnerable
package in. It reads your WideOwl findings through the REST API with a read-only API key and never
writes to WideOwl. It never runs anything from your repository: it only checks which manifest and
lock files exist to tailor the commands it suggests.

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
| Licence | A component's licence, as declared in the SBOM, is denied or not in the allow list | `gate.fail_on.licenses` (`deny`, `allow`, `unknown`); off by default |

A CISA KEV listing is a signal that a vulnerability is exploited somewhere, not evidence that your
product is exploited. Record your own determination on the finding in WideOwl. If a vulnerability
in your product is actively exploited and the product is within the scope of the CRA, Article 14(1)
requires a notification. The gate reports unassessed exploitation signals but notifies no one.

**Actionable** findings are open findings, minus those with a VEX status of `not_affected` or `fixed`
and those with an approved, unexpired risk acceptance. A risk acceptance does not waive the
exploitation rule unless `risk_acceptance_waives_exploitation: true`. The file has no ignore list.
Exceptions are VEX statements and risk acceptances recorded in WideOwl, where they are justified,
approved, time-limited and audited.

## `.wideowl.yaml`

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/geomtech/wideowl-gate/v0.2.0/gate/schema/wideowl-v1.schema.json
version: 1
organization: 6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b   # Organization → API keys
product: 7a9e0b1c-2d3e-4f50-9a1b-2c3d4e5f6a7b        # in the product's URL
api_url: https://app.wideowl.com/api
gate:
  fail_on:
    severity: high              # critical | high | medium | low | off
    unknown_severity: false
    exploitation: signal        # signal | determined | off
    overdue: true
    untriaged_after_days: 14    # null = off
    licenses:
      deny: [AGPL-3.0*, GPL-3.0*]   # SPDX identifiers; a trailing * matches any suffix
      # allow: [MIT, Apache-2.0, BSD-3-Clause, ISC]   # when set, everything else fails
      unknown: false                # also fail on components that declare no licence
  risk_acceptance_waives_exploitation: false
  wait_for_matching: 5m
```

`wideowl-gate init --org <id> --product <id>` prints this file, `wideowl-gate validate` checks it
and `wideowl-gate schema` prints the [JSON Schema](https://raw.githubusercontent.com/geomtech/wideowl-gate/v0.2.0/gate/schema/wideowl-v1.schema.json).
The file holds no secrets. Unknown keys are refused, and a file containing a WideOwl API key, even in
a comment, is refused with an instruction to revoke the key.

Use the API URL of the environment that holds your product. The examples use the production URL.
With a staging account, use `https://staging.wideowl.com/api` and a key issued by staging.

## What developers see

Every run prints, for each violation, why it breaks the policy and the lowest fixed version above
the installed one. A "How to fix" section groups findings by package, with one upgrade that fixes
all of them:

```text
[Severity threshold] CVE-2022-24999 in qs@6.7.0: severity high is at or above the high threshold; fixed in 6.7.3
    https://app.wideowl.com/go/orgs/<org>/findings/<finding>

How to fix:
  qs 6.7.0 → 6.7.3 (fixes CVE-2022-24999; via express@4.17.0; npm)
      $ pnpm update --recursive qs@6.7.3
      In pnpm-workspace.yaml:
        overrides:
          "qs": "^6.7.3"
      It comes in through express@4.17.0: upgrading that dependency to a version that requires qs 6.7.3 or later is the cleanest fix. ...
```

Commands are suggestions for the package manager the repository uses (npm, pnpm, Yarn, Go,
pip, Poetry, uv, Pipenv, Maven, Gradle, Cargo, NuGet, Composer, Bundler), detected from the
manifest and lock files at the root of the workspace (`--workspace`, default: the directory of
`.wideowl.yaml`). Direct and transitive dependencies are told apart when the SBOM carries a
dependency graph (CycloneDX `dependencies`, SPDX `DEPENDS_ON`).

The same information is available as:

| Output | Flag | Where it shows |
|---|---|---|
| Pull request comment, updated in place | `--comment auto` (default) | GitHub pull requests (`GITHUB_TOKEN` with `pull-requests: write`) and GitLab merge requests (`WIDEOWL_GITLAB_TOKEN`) |
| SARIF 2.1.0 | `--sarif <file>` | GitHub code scanning, other SARIF viewers |
| GitLab Code Quality | `--gitlab-codequality <file>` | The merge request widget and diff |
| JUnit XML | `--junit <file>` | Test report views of GitLab, Jenkins, Azure Pipelines, Bitbucket |
| Markdown | `--markdown <file>` | Any system that can post a comment or show a summary |
| GitHub annotations and job summary | automatic in GitHub Actions | The run's summary page |

A clean pull request gets no new comment; an earlier comment is updated to say the gate passes.
A comment that cannot be posted (missing permission, a pull request from a fork) is a warning and
never changes the result. Links open the finding in WideOwl (`--app-url`, default: the API URL
without `/api`).

## Diff mode: fail on what a change adds

On a pull request, fail only on findings the change introduces, not on everything already in your
last release:

```sh
wideowl-gate --release-version "pr-42-$SHA" --base-latest              # most recent "released" release
wideowl-gate --release-version "pr-42-$SHA" --base-release-version 1.4.0
```

A finding is new when the base release has no open finding for the same package (any version) and
vulnerability (or one of its aliases). Findings already in the base are listed as "already there,
not failing this change"; findings of the base that the change removes are listed as "fixed by this
change". The no-SBOM rule always applies, and licence problems are new when the base does not have
the same package under the same licence. SARIF and Code Quality reports always contain every open
finding, so GitHub and GitLab can compare branches themselves.

Upload a pull request's SBOM to its own release with the status `planned`
(`WIDEOWL_RELEASE_STATUS=planned upload-sbom.sh bom.json "pr-42-$SHA"`): `--base-latest` never
compares with a planned release.

## GitHub Actions

Run the gate after the SBOM upload, which waits until the SBOM is processed.

```yaml
permissions:
  contents: read
  pull-requests: write     # the gate's pull request comment
  security-events: write   # optional: SARIF upload to code scanning
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      # ... generate the SBOM and upload it as release "pr-<number>-<sha>" (status planned) on pull
      # requests, or as the tag's version on tags ...
      - uses: geomtech/wideowl-gate@v0
        id: gate
        with:
          api-key: ${{ secrets.WIDEOWL_API_KEY }}
          release-version: ${{ github.event_name == 'pull_request' && format('pr-{0}-{1}', github.event.number, github.sha) || '' }}
          # release-version defaults to the tag name without a leading "v"
          # diff: auto (default) compares pull requests with the latest released release
          # comment: "true" (default) comments on the pull request
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.gate.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.gate.outputs.sarif-file }}
          category: wideowl-gate
```

Outputs: `result` (`pass`, `fail`, `error`), `exit-code`, `violations`, `sarif-file`. Violations
appear as error annotations, in the job summary and in the pull request comment. Inputs:
`api-key`, `api-url`, `release-version`, `release-id`, `base-release-version`, `base-release-id`,
`diff` (`auto`, `true`, `false`), `comment` (`true`, `false`), `github-token`, `config`, `timeout`,
`gate-version`.

## GitLab CI

```yaml
wideowl-gate:
  stage: test
  image: alpine:3.21
  variables:
    GATE_VERSION: v0.2.0
  script:
    - apk add --no-cache curl
    - name="wideowl-gate_${GATE_VERSION}_linux_amd64"
    - base="https://github.com/geomtech/wideowl-gate/releases/download/${GATE_VERSION}"
    - curl -sSfLO "$base/$name.tar.gz" && curl -sSfLO "$base/checksums.txt"
    - grep " $name.tar.gz\$" checksums.txt | sha256sum -c -
    - tar xzf "$name.tar.gz"
    - |
      if [ -n "$CI_MERGE_REQUEST_IID" ]; then
        set -- --release-version "mr-${CI_MERGE_REQUEST_IID}-${CI_COMMIT_SHORT_SHA}" --base-latest
      else
        set -- --release-version "${CI_COMMIT_TAG#v}"
      fi
      "./$name/wideowl-gate" "$@" --gitlab-codequality gl-code-quality-report.json --junit wideowl-junit.xml
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
      junit: wideowl-junit.xml
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_TAG
```

Set `WIDEOWL_API_KEY` (masked) and, for the merge request note, `WIDEOWL_GITLAB_TOKEN`: a project
access token with the `api` scope and at least the Reporter role (the job token cannot write
notes). Without it, the gate still writes the reports.

## Any CI system

```sh
export WIDEOWL_API_KEY=...   # data:read scope, from a CI secret
wideowl-gate --release-version "$VERSION" --junit wideowl-junit.xml
```

Environment: `WIDEOWL_API_KEY` (required), `WIDEOWL_API_URL`, `WIDEOWL_RELEASE_VERSION`,
`WIDEOWL_RELEASE_ID`, `WIDEOWL_BASE_RELEASE_VERSION`, `WIDEOWL_BASE_RELEASE_ID`,
`WIDEOWL_BASE_LATEST=true`, `WIDEOWL_APP_URL`, `WIDEOWL_COMMENT` (`auto` or `off`). Flags:
`--config`, `--release-version`, `--release-id`, `--base-release-version`, `--base-release-id`,
`--base-latest`, `--api-url`, `--app-url`, `--workspace`, `--format text|json`, `--sarif`,
`--gitlab-codequality`, `--junit`, `--markdown`, `--comment auto|off`, `--timeout` (default 15m).
The JSON report (`--format json`) carries the same data, including `remediations` and `diff`.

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

Copyright 2026 GeomTech. Licensed under the [Apache License 2.0](LICENSE). The binaries include
third-party software listed, with its licences, in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
