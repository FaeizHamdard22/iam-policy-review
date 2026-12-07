# IAM Policy Review

Offline first-pass review of identity-policy JSON. Flags wildcard actions, all-resource grants, negated scope and selected sensitive permissions. Useful in code review before an AWS deployment.

## Run

Python 3.9+, standard library only.

    python3 review.py example.json
    python3 -m unittest -v

Exit codes: 0 no findings, 1 findings, 2 invalid input.

## Limitations

Findings are review prompts, not proof of exploitable permissions. Some actions require wildcard resources. Conditions, explicit denies across statements, SCPs, boundaries and resource policies are not evaluated. Use AWS IAM Access Analyzer for authoritative validation. No AWS credentials or network access are required.
