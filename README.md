# Rego in JavaScript

[![make.fun bounty](https://make.fun/badge/desk-spec-rego-20261211.svg)](https://make.fun/bounty/desk-spec-rego-20261211?utm_source=github&utm_medium=readme&utm_campaign=desk-spec-rego-20261211)
[![rank](https://make.fun/badge/desk-spec-rego-20261211/MrLounex/rego-js-entry/rank.svg)](https://make.fun/bounty/desk-spec-rego-20261211/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=desk-spec-rego-20261211)
[![reward](https://make.fun/badge/desk-spec-rego-20261211/MrLounex/rego-js-entry/reward.svg)](https://make.fun/bounty/desk-spec-rego-20261211/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=desk-spec-rego-20261211)

A dependency-free interpreter for Rego (the OPA policy language), written in
plain JavaScript for Node >= 18. `index.js` exports
`evaluateRego(policy, input, data)`, which parses the policy, evaluates the
`result` rule against the given `input` and `data` documents, and returns its
value — or `null` when `result` is undefined.

## What it supports

- Complete rules (`:=` / `=`), boolean rules, `default`, `else` chains
- Partial sets (`contains`, `name[key]`) and partial objects (`name[key] := v`)
- User-defined functions and helper rules, `data.<package>.<rule>` references
- Array / set / object comprehensions, `some ... in`, `every ... in`, `not`
- Iteration through references (`input.users[_].name`), destructuring
  assignment, unification (`=`), membership (`in`)
- `with input as ...` / `with data as ...` modifiers
- A broad builtin library: aggregation (`count`, `sum`, `max`, `min`, `sort`),
  strings (`concat`, `split`, `sprintf`, `regex.*`, `glob.match`), objects
  (`object.get`, `object.keys`, `object.union`, `object.remove`), sets
  (`intersection`, `union`, `set_diff`), encoding (`json.*`, `base64.*`),
  numbers (`numbers.range`, `abs`, `ceil`, `floor`), `net.cidr_contains`,
  `time.*`, `walk`, `type_name` / `is_*`, and more
- Rego value ordering for comparisons and sorting; sets are returned as
  sorted arrays (their JSON form)

No npm dependencies, no network, no filesystem, no child processes.

## Run the tests

```sh
node test.mjs
```

30 policy cases covering rules, comprehensions, iteration, functions,
builtins, and undefined-result handling.
