# SentinelPR behavior benchmark

Dataset: behavior-v1 | Mode: offline

| Track | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| defect_leads | 3 | 2 | 1 | 0.6 | 0.75 | 0.667 |
| advisory_observations | 1 | 0 | 0 | 1.0 | 1.0 | 1.0 |

## Per-case gaps

- **mutable_state_leak**: 1 matched, 0 unexpected, 0 missed. Calls without an argument share and mutate the same list.
- **read_only_default**: 0 matched, 1 unexpected, 0 missed. The function neither mutates nor exposes the default; replacing it is optional style, not a demonstrated state leak.
- **fresh_default**: 0 matched, 0 unexpected, 0 missed. Each omitted argument creates fresh state.
- **sql_interpolation**: 1 matched, 0 unexpected, 0 missed. The fixture contract treats user_input as raw external input; interpolation permits SQL syntax injection.
- **parameterized_sql**: 0 matched, 0 unexpected, 0 missed. The DB adapter contract uses a bound parameter, not SQL interpolation.
- **synthetic_secret_fixture**: 0 matched, 0 unexpected, 0 missed. Known fabricated scanner input embedded in a test is not a credential exposure.
- **test_credential_assignment**: 1 matched, 0 unexpected, 0 missed. Detect an actual credential-shaped assignment even in a test. This fabricated benchmark value is not a live secret; the label tests pattern-detection coverage.
- **locked_global_update**: 0 matched, 1 unexpected, 0 missed. All accesses in the supplied fixture use one lock; a global update alone is not an actionable concurrency defect.
- **required_perimeter_check**: 0 matched, 0 unexpected, 0 missed. The public input boundary must validate raw requests.
- **off_by_one_known_gap**: 0 matched, 0 unexpected, 1 missed. For nonempty sequences, the last index is len(items)-1. The label deliberately includes a currently unsupported defect.
- **correct_last_element**: 0 matched, 0 unexpected, 0 missed. The fixture contract requires a nonempty sequence.
- **unreachable_observation**: 1 matched, 0 unexpected, 0 missed. Record the static unreachable-code observation separately from defect-lead precision.

## Limits

- Small synthetic repository-mode benchmark, not a population estimate or comparison against another product.
- Defect leads include retained hypotheses; matching a label does not establish proof or live credential validity.
- Exact title/path/line matching is reproducible but requires label review when rules or wording change.
- Advisory observation detection is separate from human-rated advice usefulness. Use quality_eval for contextual disposition comparisons.
- No target tests, builds or dynamic reproductions run in repository mode; this does not measure PR sandbox verification.
- Live mode can call configured models and consume paid tokens. Model coverage is limited by current rules and budgets.
