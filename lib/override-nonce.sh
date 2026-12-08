#!/bin/bash
# Shared library: the override-nonce human-channel confirmation mechanism.
#
# Extracted 2026-09-18 from prod-safety-guard.sh so
# any future guard hook can gate a block behind the same "user must type
# `confirm <nonce>`" flow without re-implementing the nonce state machine.
#
# Two entry points:
#   - override_nonce_gate <reason>   — for a PreToolUse guard. Uses the
#     caller's globals `cmd` and `session_id`. On allow, sets `warn_context`
#     and returns 0. On deny, prints the BLOCKED message to stderr and calls
#     `exit 2` directly (matching the original prod-safety-guard.sh behavior
#     — callers that need to `return` instead of exit should not use this
#     helper from a subshell).
#   - override_nonce_confirm_prompt <prompt> <session_id> <nonce_dir> —
#     TEST-ONLY approval helper (the typed door is retired 2026-10-29; real approval is the passkey link or root approve-override). Does housekeeping (expired
#     record cleanup) and approves any `confirm <nonce>` tokens found in the
#     prompt whose pending record matches session_id. Prints the
#     hookSpecificOutput JSON itself when anything was approved; prints
#     nothing otherwise. Never blocks (no exit code contract beyond 0).
#
# State lives at one JSON file per nonce under the caller-supplied NONCE_DIR
# (both callers default this to ${OVERRIDE_NONCE_DIR:-$HOME/.claude/state/override-nonces}
# before sourcing this file — OVERRIDE_NONCE_DIR exists only so tests can
# point at a scratch dir).
#
# Hardening (2026-09-18): if session_id is empty, override_nonce_gate never
# ALLOWs — a nonce with no session_id to bind to can't be tied to a specific
# confirming conversation, so treat it the same as "not yet confirmed" and
# block with a message explaining why, instead of minting a nonce nothing
# can ever legitimately approve.

override_nonce_gate() {
    local reason="$1"
    local result status nonce

    if [ -z "${session_id:-}" ]; then
        echo "BLOCKED: $reason. This needs the user's confirmation, but no session_id is available on this request — confirmation nonces are bound to a session id and can't be issued without one. Nothing typed by the user can approve this until a session id is present." >&2
        exit 2
    fi

    # SCRIPT_DIGEST (optional, set by prod-safety-guard.sh): digests of script
    # files the command runs, so an approval covers that exact script content.
    result=$(CMD_FULL="$cmd${SCRIPT_DIGEST:+$'\n'scripts:$SCRIPT_DIGEST}" SESSION_ID="$session_id" NONCE_DIR="$NONCE_DIR" python3 - <<'PYEOF'
import glob
import hashlib
import json
import os
import secrets
import time

nonce_dir = os.environ.get("NONCE_DIR")
os.makedirs(nonce_dir, exist_ok=True)
cmd_full = os.environ.get("CMD_FULL", "")
session_id = os.environ.get("SESSION_ID", "")
cmd_hash = hashlib.sha256(cmd_full.encode()).hexdigest()
now = int(time.time())


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def atomic_write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


approved_match = None
existing_pending = None
for fp in glob.glob(os.path.join(nonce_dir, "*.json")):
    rec = load(fp)
    if not rec:
        continue
    if rec.get("cmd_sha256") != cmd_hash or rec.get("session_id") != session_id:
        continue
    if rec.get("status") == "approved" and rec.get("expires", 0) > now:
        approved_match = (fp, rec)
        break
    if rec.get("status") == "pending" and rec.get("expires", 0) > now:
        existing_pending = (fp, rec)

if approved_match:
    fp, rec = approved_match
    rec["status"] = "used"
    atomic_write(fp, rec)
    print("ALLOW %s" % rec["nonce"])
elif existing_pending:
    fp, rec = existing_pending
    print("PENDING %s" % rec["nonce"])
else:
    nonce = secrets.token_hex(3)
    rec = {
        "nonce": nonce,
        "cmd_sha256": cmd_hash,
        "session_id": session_id,
        "created": now,
        "expires": now + 600,
        "status": "pending",
    }
    atomic_write(os.path.join(nonce_dir, nonce + ".json"), rec)
    print("PENDING %s" % nonce)
PYEOF
)
    status=$(echo "$result" | awk '{print $1}')
    nonce=$(echo "$result" | awk '{print $2}')
    if [ "$status" = "ALLOW" ]; then
        warn_context="⚠ PRODUCTION SAFETY: $reason — proceeding under user-confirmed nonce $nonce."
        return 0
    fi
    # The nonce has to be TYPED by the human, so this is always the complex
    # end-of-turn shape (docs/agent-reference/turn-ending.md). Naming the header
    # here lands the nonce in it on the first try, instead of leaving
    # turn-ending-check.sh to catch a buried nonce after the fact.
        # Standalone (plugin) mode: no host paths or endpoints in the text; the escalation line only when configured.
        echo "BLOCKED: $reason. This needs the owner's approval. Ask the owner to approve nonce $nonce with your approval command (approve-override $nonce). Only the owner can approve it; your own output cannot. Then re-run the identical command once (any change invalidates it). The approval expires in 10 minutes.${RULE_TOOLKIT_NOTIFY_URL:+ In a headless session with no owner, do not wait: escalate via POST $RULE_TOOLKIT_NOTIFY_URL.}" >&2
    exit 2
}

# override_nonce_confirm_prompt <prompt> <session_id> <nonce_dir>
# Test-only approval helper (typed door retired). Prints hookSpecificOutput JSON when
# something was approved; prints nothing otherwise. Always safe to call —
# never exits non-zero itself.
override_nonce_confirm_prompt() {
    local prompt="$1" session_id="$2" nonce_dir="$3"
    [ -d "$nonce_dir" ] || return 0
    PROMPT_TEXT="$prompt" SESSION_ID="$session_id" NONCE_DIR="$nonce_dir" python3 - <<'PYEOF'
import glob
import json
import os
import re
import time

nonce_dir = os.environ.get("NONCE_DIR")
prompt = os.environ.get("PROMPT_TEXT", "")
session_id = os.environ.get("SESSION_ID", "")
now = int(time.time())


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def atomic_write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


# Housekeeping: delete records expired more than a day ago, regardless of match.
for fp in glob.glob(os.path.join(nonce_dir, "*.json")):
    rec = load(fp)
    if not rec:
        continue
    if rec.get("expires", 0) < now - 86400:
        try:
            os.remove(fp)
        except OSError:
            pass

tokens = re.findall(r"\bconfirm\s+([0-9a-fA-F]{6})\b", prompt, re.IGNORECASE)
approved = []
for nonce in tokens:
    fp = os.path.join(nonce_dir, nonce.lower() + ".json")
    rec = load(fp)
    if not rec:
        continue
    if rec.get("status") != "pending":
        continue
    if rec.get("expires", 0) <= now:
        continue
    if rec.get("session_id") != session_id:
        continue
    rec["status"] = "approved"
    atomic_write(fp, rec)
    approved.append(rec["nonce"])

if approved:
    ctx = "Override nonce %s approved for one run of the exact blocked command." % ", ".join(approved)
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": ctx}}))
PYEOF
}
