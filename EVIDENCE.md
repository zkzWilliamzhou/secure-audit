# Evidence ledger — secure-audit

Generated 2026-12-03 from a clean shallow clone at `HEAD`.

| Claim | Command | Verdict |
|---|---|---|
| Repository is cloneable | `gh repo clone zkzWilliamzhou/secure-audit` | PASS |
| Tests are runnable | `node --test test/*.test.js test/smoke.test.js 2>/dev/null || node --test test/smoke.test.js` | FAIL |
| README is present | `test -f README.md` | PASS |

## Observed output (first 30 lines)

```text
TAP version 13
# node:internal/modules/cjs/loader:1386
#   throw err;
#   ^
# Error: Cannot find module '@playwright/test'
# Require stack:
# - /private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-_pvju3bz/secure-audit/test/example.test.js
#     at Function._resolveFilename (node:internal/modules/cjs/loader:1383:15)
#     at defaultResolveImpl (node:internal/modules/cjs/loader:1025:19)
#     at resolveForCJSWithHooks (node:internal/modules/cjs/loader:1030:22)
#     at Function._load (node:internal/modules/cjs/loader:1192:37)
#     at TracingChannel.traceSync (node:diagnostics_channel:328:14)
#     at wrapModuleLoad (node:internal/modules/cjs/loader:237:24)
#     at Module.require (node:internal/modules/cjs/loader:1463:12)
#     at require (node:internal/modules/helpers:147:16)
#     at Object.<anonymous> (/private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-_pvju3bz/secure-audit/test/example.test.js:4:26)
#     at Module._compile (node:internal/modules/cjs/loader:1705:14) {
#   code: 'MODULE_NOT_FOUND',
#   requireStack: [
#     '/private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-_pvju3bz/secure-audit/test/example.test.js'
#   ]
# }
# Node.js v22.22.2
# Subtest: test/example.test.js
not ok 1 - test/example.test.js
  ---
  duration_ms: 45.527167
  type: 'test'
  location: '/private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-_pvju3bz/secure-audit/test/example.test.js:1:1'
  failureType: 'testCodeFailure'
```

Exit code: `1`

## Limits

This ledger records **runnable smoke evidence only**. It does not prove correctness, security, or fitness for production. Commands were executed locally on 2026-12-03; CI status must be checked separately on GitHub Actions.
