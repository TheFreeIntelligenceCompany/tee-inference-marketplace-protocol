# TIMP acceptance qualification records

`acceptance_cases.csv` is a mechanical transcription of the 49 planned
acceptance cases in section 7 of the TIMP review (`H01–H11`, `M01–M12`,
`P01–P12`, `S01–S14`), with columns `id,case,expected`. It contains no
claimed results.

`check_acceptance.py` is an offline, standard-library-only completeness
checker. It compares a run record file against the matrix and reports
coverage. It does not certify acceptance, enforce policy, or make
security decisions, and it never trusts a self-declared success field in
the run record.

## Private settlement examples

[private-vectors.json](private-vectors.json) provides synthetic inputs and fixed encrypted outputs for the buyer, seller and keeper. Its test keys are derived from public labels. Never use them for funds or real conversations. The test chain ID and address specify the signature domain only. The example requires no chain access.

1. Derive the four disposable keys as described in the file. Reconstruct the channel from the domain, buyer, salt, terms and deposit. Recompute the settings, policy and job identifiers and compare the buyer voucher and signature with the fixed values.
2. Validate the public meter signature, encrypted package commitment, release commitment, charge and ceiling without the reader key. The expected charge is three test micro-units.
3. As the reader, decrypt the fixed envelope and check the inner execution statement and complete result. Encryption uses randomness. Another implementation should verify the supplied ciphertext and compare the decoded values. Newly encrypted bytes can differ.
4. Repeat with the two invalid envelopes. Both pass the public meter checks. The buyer must reject a partial result and a changed answer with the original execution signature. Distinguish an invalid delivery from the public payment status.

The [Python test](../../enclave/gcp_cs_probe/test_private_vectors.py) exercises these examples and rejects inconsistent domain and channel inputs. It also requires rejection of the synthetic object on the hardware appraisal path. This fixture does not establish independent implementation compatibility or qualify a real H100.

## Run record format

JSON object with a `records` list (a bare list is also accepted). Each
record:

| field      | required            | meaning                                        |
| ---------- | ------------------- | ---------------------------------------------- |
| `id`       | always              | case id from the matrix, e.g. `H01`            |
| `result`   | always              | `pass`, `fail`, `blocked`, or `untested`       |
| `revision` | pass and fail       | tested software/hardware revision              |
| `profile`  | pass and fail       | acceptance profile name                        |
| `evidence` | pass and fail       | evidence type, e.g. `hardware` or `software`   |
| `observed` | pass and fail       | observed outcome                               |
| `artifact` | pass and fail       | sanitized artifact reference                   |
| `expected` | optional            | flagged if it differs from the matrix          |

Unknown keys are ignored. Example (synthetic values only):

```json
{
  "records": [
    {
      "id": "H01",
      "result": "pass",
      "revision": "65f6883",
      "profile": "strict-h100-tdx",
      "evidence": "hardware",
      "observed": "Accepted only the validated configuration.",
      "artifact": "evidence/h01-quote.json"
    },
    { "id": "M01", "result": "untested" }
  ]
}
```

## Usage

```sh
cd protocol/conformance/qualification

# Coverage check: every case must have exactly one well-formed record
# with a decided result; pass/fail need complete evidence fields.
python3 check_acceptance.py run_record.json

# Full hardware acceptance check: additionally, every case must record
# a pass backed by evidence type "hardware". Software-tested or
# synthetic passes do not count.
python3 check_acceptance.py run_record.json --hardware-acceptance

# Alternate matrix file
python3 check_acceptance.py run_record.json --cases other_cases.csv
```

The report is JSON on stdout. `coverage_complete` says whether every case
has exactly one well-formed record with complete evidence for a decided
result. `reported_all_passed` says whether every case reports a valid pass.
The legacy `complete` field mirrors `coverage_complete` in coverage mode and
`reported_all_passed` in hardware mode. `matrix` contains each case's
expected outcome and its reported result, revision, profile, evidence type,
observed outcome and artifact reference. `untested` lists cases without a
valid decided record; a hardware run with mixed revisions or profiles is
incomplete as one run but does not relabel its individual records as
untested.

## Exit status

- `0` — complete. In coverage mode every case has a decided, well-formed
  record; inspect `reported_all_passed` to see whether every case passed.
  In `--hardware-acceptance` mode every case recorded a hardware-evidenced
  pass on one revision and profile.
- `1` — incomplete or invalid records (missing, untested, blocked,
  duplicate, malformed, unknown ids, incomplete evidence, expected
  mismatch, non-hardware pass, failed case).
- `2` — input error (unreadable or invalid files).

## Tests

```sh
cd protocol/conformance/qualification
python3 -m unittest -v test_check_acceptance
```

Tests use synthetic cases and records only.
