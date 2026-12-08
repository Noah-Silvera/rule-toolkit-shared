# rule-toolkit-shared

Shared bash and python helpers for the rule-enforcement toolkit: override nonces (owner-approved exceptions to a block) and quote-aware shell command segmentation.

Small library vendored into the hook plugins of the rule-enforcement toolkit. It is not a plugin you install on its own.

- `lib/override-nonce.sh`: when a guard blocks something that the owner may still want, the guard mints a short-lived nonce bound to the exact command. Only the owner can approve it (your own output cannot), the agent re-runs the identical command once, and any change invalidates it.
- `lib/segment-split.sh`: splits a shell command into segments the way a shell would (quotes, `&&`, `;`, pipes, `bash -c` wrappers), so a guard matches real invocations and not words inside a quoted string.

Config: `RULE_TOOLKIT_STATE_DIR` (state root, nonces live in `override-nonces/`), `RULE_TOOLKIT_NOTIFY_URL` (optional escalation endpoint for headless sessions).

## Install

```
/plugin marketplace add Noah-Silvera/rule-toolkit-shared
/plugin install rule-toolkit-shared@rule-toolkit-shared
```

Part of the rule-enforcement toolkit for Claude Code (fail closed, block and never rewrite, ratchet baselines, report a bypass instead of using it). MIT licensed.
