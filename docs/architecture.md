# Assessment contract

The Python implementation owns SBOM normalization, ecosystem version comparisons, OSV candidate downloads and local matching, SPDX license policy evaluation, Python AST rules, and Word generation. It does not invoke TypeScript or Trivy. Syft is optional and used only for SBOM generation.

`report.json` uses SecuLens schema 1.4: tool/version, creation time, customer, target, SBOM and database hashes, normalized components/dependencies/warnings, per-component checks, findings (with optional priority, waiver, remediation and reviewer note records) and limitations. Fixed input text, advisory records and `created_at` produce deterministic assessment JSON. Word font embedding uses a generated GUID, so DOCX bytes are not deterministic.

`validation.py` validates SBOM and report JSON offline against the schemas bundled in `src/seculens/schemas/` (shared byte-for-byte with the TypeScript and PHP repositories). It never resolves remote references.

Advisory IDs and aliases are merged transitively per component. No CVSS severity is inferred from match count. `cvss4.py` scores CVSS 4.0 vectors, and `priority.py` ranks findings from the policy `context` without changing severity. Unknown package identities, unsupported version syntax and unevaluable candidate ranges are reported as incomplete coverage. Syntax errors are also coverage findings. Static review candidates do not establish exploitability. `dataflow.py` tracks taint from user input sources to sinks within one function or the module's top level; the shared `dataflow.json` fixture holds the cases for all three implementations, and this repository checks the Python ones.

Offline mode saves the exact supplied SBOM and database text. OSV mode saves the fetched candidate records and performs version comparison locally, rather than trusting version-filtered remote matches. SPDX license obligations beyond the configured allow/deny policy are not determined.

See the README customer report mode section for severity evidence and layout options.

## Supply-chain checks

Lockfile integrity (`package-lock.json`, `composer.lock`) runs on every scan without network access. `--cool-off` looks up release dates for npm, PyPI and Packagist components and evaluates them with a pure function, so the decision is tested offline against the shared `supply-chain.json` fixture, which all three implementations must reproduce field for field. Failed lookups produce no finding; the subjects without a usable date are returned as `unverified`, and any such subject adds a fixed coverage limitation to the report (`expectedUnverified` in the shared fixture).

## Waivers

`--waivers` reads a file that follows `schemas/waivers-1.0.schema.json`. Waivers are applied after every other check, by a pure function evaluated on the report date (UTC), so the shared `waivers.json` fixture tests matching, expiry and the `WAIVER-EXPIRED` and `WAIVER-UNMATCHED` findings offline in all three implementations. A waived finding keeps its status; only exit codes ignore it.

## Baseline diffs

`seculens diff` reads two reports that pass report schema validation and compares their findings with a pure function, so the shared `diff.json` fixture checks pairing, change detection and waiver carry-over offline in all three implementations. Carried waivers are evaluated on the current report's date (UTC); the diff itself has no timestamp, so the same two reports always produce the same output. The output follows `schemas/diff-1.1.schema.json`.

## Remediation, notes and templates

The upgrade target of a vulnerability finding is computed by a pure function of the component and the OSV records merged into the finding: the lowest `fixed` event above the installed version that every record reports as not affected, using the same version comparison as matching. Reviewer notes are applied after waivers by a pure function, like waivers. The shared `remediation.json` and `notes.json` fixtures check both offline in all three implementations; `template.json` checks template validation. Templates affect only the Word report.
