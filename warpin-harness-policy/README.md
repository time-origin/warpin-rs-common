# warpin-harness-policy

Deterministic policy and safety guardrails for the Warpin Harness SDK:

- `LocalPermissionEvaluator`: sandbox-scope unconditional allow plus full host-scope truth table across `RequestReview | Auto | Turbo` × `ReadOnly | WorkspaceWrite | OutOfWorkspace | Destructive | SelfUpgrade`
- `ExfiltrationGuard`: URL allowlist (user inputs, search results, clean same-origin doc links) blocking crafted unknown domains and secret-like exfiltration queries
- `BudgetGuard`: hard physical step and duration fuse that cannot be bypassed once tripped
