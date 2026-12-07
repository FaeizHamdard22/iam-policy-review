import json
import sys
from pathlib import Path

def review(policy):
    if not isinstance(policy, dict):
        raise ValueError("Policy must be an object")
    statements = policy.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise ValueError("Statement must be a nonempty list or object")
    findings = []
    for i, s in enumerate(statements):
        if not isinstance(s, dict) or s.get("Effect") not in ("Allow", "Deny"):
            raise ValueError("Invalid statement")
        if s["Effect"] == "Deny":
            continue
        def values(key):
            v = s.get(key, [])
            v = [v] if isinstance(v, str) else v
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError("Invalid " + key)
            return v
        actions = values("Action")
        resources = values("Resource")
        if not actions and "NotAction" not in s:
            raise ValueError("Missing Action")
        if not resources and "NotResource" not in s:
            raise ValueError("Missing Resource")
        if any("*" in a or "?" in a for a in actions):
            findings.append((i, "WILDCARD_ACTION"))
        if "*" in resources:
            findings.append((i, "ALL_RESOURCES"))
        if "NotAction" in s or "NotResource" in s:
            findings.append((i, "NEGATED_SCOPE"))
        if any(a.lower() in ("iam:passrole","iam:createpolicyversion","iam:attachrolepolicy","sts:assumerole") for a in actions):
            findings.append((i, "SENSITIVE_ACTION"))
    return findings

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 review.py POLICY.json", file=sys.stderr)
        return 2
    try:
        result = review(json.loads(Path(sys.argv[1]).read_text()))
    except (OSError, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 2
    for i, code in result:
        print(f"Statement {i+1}: {code}")
    return int(bool(result))

if __name__ == "__main__":
    sys.exit(main())
