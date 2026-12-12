# TIMP acceptance qualification records

`acceptance_cases.csv` is a mechanical transcription of the 49 decided
acceptance cases in section 7 of the TIMP review (`H01–H11`, `M01–M12`,
`P01–P12`, `S01–S14`), with columns `id,case,expected`. It contains no
claimed results.

`check_acceptance.py` is an offline, standard-library-only completeness
checker. It compares a run record file against the matrix and reports
coverage. It does not certify acceptance, enforce policy, or make
security decisions, and it never trusts a self-declared success field in
the run record.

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

The report is JSON on stdout: `complete`, `result_counts`,
`problem_counts`, `untested` (cases still missing a decided result:
missing, untested, or blocked), `missing`, and a `problems` list.

## Exit status

- `0` — complete. In coverage mode this means every case has a decided,
  well-formed record; it does **not** mean the run passed. In
  `--hardware-acceptance` mode it means every case recorded a
  hardware-evidenced pass.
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
