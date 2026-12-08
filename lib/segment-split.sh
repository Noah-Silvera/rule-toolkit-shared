#!/bin/bash
# Shared library: quote-aware command segmentation with recursive
# shell-runner unwrapping.
#
# Extracted 2026-09-18 from prod-safety-guard.sh so jj-discipline-guard.sh
# can reuse the identical segment-splitting logic instead of
# re-implementing quote-handling and wrapper-unwrapping from scratch — a
# second, subtly different implementation is exactly the kind of thing
# that reintroduces the prose-vs-real-invocation bugs this was built to
# fix in the first place (see the design notes below, preserved from the
# original prod-safety-guard.sh header).
#
# Usage: build_segments "$cmd" — emits one "RAW<SOH>STRIPPED" line per
# effective segment to stdout (SOH = \x01). RAW keeps the original,
# unstripped text (env-assignment prefix intact); STRIPPED is
# tokenized-and-rejoined (quotes gone, env prefix gone, whitespace
# normalized) — this is what pattern checks should match against.
#
# --- Segment extraction, with recursive shell-runner unwrapping ---
#
# Every pattern check below runs against ONE "effective segment" at a time.
# An effective segment is either (a) a literal top-level piece of the command
# (split on &&/||/;/|, quote-aware), or (b) — new as of 2026-09-10 — the
# INNER payload of a shell-runner/wrapper command, recursively re-split and
# re-analyzed the same way, up to a bounded depth. This closes two related
# but distinct bug classes found in production use:
#
# 1. Quoted PROSE (a `jj describe -m "..."` commit message, a curl `-d`
#    body) must never be pattern-matched as if it were an invocation.
#    `jj split ... -m "...a raw docker compose up is blocked..."` was
#    flagged purely because the commit message prose mentioned "docker
#    compose up" (2026-09-10, first fix: erase quoted-string CONTENTS
#    before matching — see the old `strip_quoted()` this replaced).
# 2. But that fix over-corrected: `bash -c "docker compose up -d"`,
#    `eval "docker compose up -d"`, `sh -c 'npm run docker:up'`, and
#    `echo "docker compose up -d" | bash` all quote a payload that DOES
#    execute — naive quote-stripping made these into bypasses (confirmed
#    2026-09-10 via coordinator-supplied live probes, all returned exit 0).
#
# The fix for both: don't erase quotes blindly. Tokenize each segment
# (shlex, so quoting is resolved exactly like a real shell would) and check
# whether its command word is a shell/wrapper (bash, sh, zsh, dash, eval,
# exec, su -c, sudo, nohup, timeout, nice, ionice, flock, env, xargs,
# script -c). If so, extract the REAL inner command text (the -c argument,
# eval's concatenated arguments, or the wrapped command's own remaining
# args) and recurse into it (bounded to depth 3, matching the coordinator's
# `bash -c 'sh -c "..."'` nesting case). If not a wrapper, the segment's own
# text is a real, already-fully-resolved command — represent it for
# matching as its shlex-tokenized-and-rejoined form (quotes gone, env
# prefix gone, whitespace-normalized) so purely-cosmetic differences don't
# matter, while prose that was never a separate token boundary (e.g. text
# inside a `-m "..."` value) stays trapped inside that one token and can
# never become e.g. the FIRST token of the line (which is what every
# anchored `^docker`/`^npm`/`^wmill` check actually requires).
#
# `echo "<literal>" | bash` (or `| sh`) is handled as a special pipeline
# case: if a stage feeds directly into a bare shell-runner (no `-c`, i.e.
# it's reading the script from stdin) and the immediately preceding stage
# is a literal `echo`/`printf` (no command substitution to resolve), the
# echoed text is recursively analyzed too. Other stdin sources (`cat file |
# bash`, `curl url | bash`) can't be statically resolved and are left
# unexpanded — the wrapper segment itself is still checked as plain text
# (harmless on its own; this is a known, accepted gap, not a silent "allow
# anything piped into bash").
#
# Emits one "RAW<SOH>STRIPPED" pair per effective segment. RAW keeps the
# original, unstripped text of that segment/level; STRIPPED is what every
# pattern check matches against (env-assignment prefixes, including the
# historical SINGLE_SERVICE_RECOVERY_CONFIRMED=1/AUTHENTIK_ADMIN_CONFIRMED=1/
# MATRIX_STOP_CONFIRMED=1 tokens, are stripped like any other leading VAR=val
# — they are inert now; see override_nonce_gate() below for how an
# override-eligible block is actually confirmed).
build_segments() {
    CMD_TO_ANALYZE="$1" python3 - <<'PYEOF'
import hashlib
import os
import re
import shlex
import sys

cmd = os.environ.get("CMD_TO_ANALYZE", "")

SHELL_RUNNERS = {"bash", "sh", "zsh", "dash"}
MAX_DEPTH = 3
ENV_ASSIGN_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
SOH = "\x01"

effective = []  # list of (raw, stripped)


def split_ops(text, ops2, ops1):
    """Quote-aware split on 2-char ops (checked first) then 1-char ops."""
    segments, current = [], []
    i, n = 0, len(text)
    in_single = in_double = False
    while i < n:
        c = text[i]
        if in_single:
            current.append(c)
            if c == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if c == "\\" and i + 1 < n and text[i + 1] in "\\\"$`":
                current.append(c)
                current.append(text[i + 1])
                i += 2
                continue
            current.append(c)
            if c == '"':
                in_double = False
            i += 1
            continue
        if c == "'":
            in_single = True
            current.append(c)
            i += 1
            continue
        if c == '"':
            in_double = True
            current.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            current.append(c)
            current.append(text[i + 1])
            i += 2
            continue
        matched = False
        for op in ops2:
            if text[i:i + len(op)] == op:
                segments.append("".join(current))
                current = []
                i += len(op)
                matched = True
                break
        if matched:
            continue
        if c in ops1:
            segments.append("".join(current))
            current = []
            i += 1
            continue
        current.append(c)
        i += 1
    segments.append("".join(current))
    return segments


def split_chains(text):
    # Newline is a command separator too: without it `echo hi<NL>docker
    # compose down` was one segment headed by `echo` (2026-10-28).
    return split_ops(text, ["&&", "||"], [";", "\n"])


def split_pipeline(text):
    return [s.strip() for s in split_ops(text, [], ["|"])]


def tokenize(seg):
    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def strip_env_prefix(tokens):
    i = 0
    while i < len(tokens) and ENV_ASSIGN_RE.match(tokens[i]):
        i += 1
    return tokens[i:]


def drop_leading_flags(tokens, value_flags=frozenset()):
    i = 0
    while i < len(tokens) and tokens[i].startswith("-"):
        if tokens[i] in value_flags:
            i += 2
        else:
            i += 1
    return tokens[i:]


def add_effective(raw, stripped):
    raw = raw.strip()
    stripped = stripped.strip()
    if stripped:
        effective.append((raw, stripped))


# Opt-in: only prod-safety-guard.sh sets this; other guards keep inline-only analysis.
EXPAND_SCRIPTS = os.environ.get("SEGMENT_EXPAND_SCRIPTS") == "1"
MAX_SCRIPT_BYTES = 262144
# Sanctioned deploy scripts police themselves and are allowlisted by name in
# prod-safety-guard.sh; expanding them would gate the very commands the
# allowlist exists to wave through.
SANCTIONED_SCRIPT_RE = re.compile(
    r"(^|/)scripts/(deploy-[A-Za-z0-9_-]+|promote-app|rollback-app|upgrade-app)\.sh$"
)
script_digests = {}  # path -> sha256 of the content that was inspected


def read_script(path):
    """Content of a shell script file, or None (missing / unreadable / too
    big / not a shell script / sanctioned). Records its digest so the nonce
    gate can bind an approval to this exact content."""
    if SANCTIONED_SCRIPT_RE.search(path):
        return None
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_SCRIPT_BYTES:
            return None
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    text = raw.decode("utf-8", errors="replace")
    if text.startswith("#!") and "sh" not in text.split("\n", 1)[0]:
        return None  # python/node/etc: not statically analysable here
    script_digests[path] = hashlib.sha256(raw).hexdigest()
    return strip_heredoc_bodies(text.replace("\\\n", " "))


def script_body(toks):
    """If this stage runs a script FILE (bash f.sh, source f, . f, ./f.sh),
    return its text for recursive analysis; otherwise None."""
    head = toks[0]
    path = None
    if head in SHELL_RUNNERS and "-c" not in toks:
        # -n / -o noexec only parse the script; nothing in its body runs.
        for i in range(1, len(toks)):
            if not toks[i].startswith("-"):
                break
            if re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", toks[i]) or (toks[i] == "-o" and toks[i + 1:i + 2] == ["noexec"]):
                return None
        rest = drop_leading_flags(toks[1:], {"-o", "-O", "--rcfile", "--init-file"})
        path = rest[0] if rest else None
    elif head in ("source", "."):
        path = toks[1] if len(toks) > 1 else None
    elif "/" in head:
        path = head
    if not path:
        return None
    if head not in SHELL_RUNNERS and head not in ("source", "."):
        # direct execution: only shebang shell scripts
        try:
            with open(path, "rb") as f:
                if not f.read(2) == b"#!":
                    return None
        except OSError:
            return None
    return read_script(path)


def expand(text, depth):
    for chain in split_chains(text):
        stages = split_pipeline(chain)
        n = len(stages)
        for idx, stage in enumerate(stages):
            if not stage.strip():
                continue
            toks = tokenize(stage)
            toks_noenv = strip_env_prefix(toks)
            if not toks_noenv:
                continue
            head = toks_noenv[0]

            if depth < MAX_DEPTH:
                if head in SHELL_RUNNERS and "-c" in toks_noenv:
                    ci = toks_noenv.index("-c")
                    if ci + 1 < len(toks_noenv):
                        expand(toks_noenv[ci + 1], depth + 1)
                        continue
                if head == "eval":
                    payload = " ".join(toks_noenv[1:])
                    if payload:
                        expand(payload, depth + 1)
                    continue
                if head == "exec":
                    payload = " ".join(toks_noenv[1:])
                    if payload:
                        expand(payload, depth + 1)
                    continue
                if head == "su" and "-c" in toks_noenv:
                    ci = toks_noenv.index("-c")
                    if ci + 1 < len(toks_noenv):
                        expand(toks_noenv[ci + 1], depth + 1)
                    continue
                if head == "sudo":
                    rest = drop_leading_flags(toks_noenv[1:], {"-u", "-g", "-p"})
                    if rest:
                        expand(" ".join(rest), depth + 1)
                        continue
                if head == "nohup":
                    rest = toks_noenv[1:]
                    if rest:
                        expand(" ".join(rest), depth + 1)
                        continue
                if head == "timeout":
                    rest = drop_leading_flags(
                        toks_noenv[1:], {"-s", "--signal", "-k", "--kill-after"}
                    )
                    if rest:
                        rest = rest[1:]  # drop the duration argument
                    if rest:
                        expand(" ".join(rest), depth + 1)
                        continue
                if head in ("nice", "ionice"):
                    rest = drop_leading_flags(
                        toks_noenv[1:], {"-n", "-c", "--adjustment", "--class"}
                    )
                    if rest:
                        expand(" ".join(rest), depth + 1)
                        continue
                if head == "flock":
                    rest = drop_leading_flags(toks_noenv[1:], {"-w", "--timeout"})
                    if rest:
                        rest = rest[1:]  # drop the lockfile/fd argument
                    if rest:
                        expand(" ".join(rest), depth + 1)
                        continue
                if head == "env":
                    rest = strip_env_prefix(toks_noenv[1:])
                    rest = drop_leading_flags(rest, {"-u"})
                    if rest:
                        expand(" ".join(rest), depth + 1)
                        continue
                if head == "xargs":
                    rest = drop_leading_flags(
                        toks_noenv[1:], {"-n", "-I", "-P", "-d", "-E"}
                    )
                    if rest:
                        expand(" ".join(rest), depth + 1)
                        continue
                if head == "script":
                    payload = None
                    for j, t in enumerate(toks_noenv):
                        if t.startswith("-") and not t.startswith("--") and "c" in t:
                            if j + 1 < len(toks_noenv):
                                payload = toks_noenv[j + 1]
                                break
                    if payload:
                        expand(payload, depth + 1)
                        continue
                body = script_body(toks_noenv) if EXPAND_SCRIPTS else None
                if body is not None:
                    expand(body, depth + 1)
                    continue

            # Not a wrapper (or depth limit reached) — this stage's own text
            # is a real, already-executed command. RAW = original text
            # (env prefix intact, for the confirmation-token checks);
            # STRIPPED = tokenized-and-rejoined (quotes/prose-in-a-single-
            # token gone, env prefix gone, whitespace-normalized).
            add_effective(stage, " ".join(toks_noenv))

            # `echo "<literal>" | bash` / `| sh`: if the NEXT stage is a bare
            # shell-runner reading stdin (no -c) and THIS stage is a literal
            # echo/printf, recurse into the echoed text.
            if depth < MAX_DEPTH and idx == n - 2:
                next_toks_noenv = strip_env_prefix(tokenize(stages[idx + 1]))
                if (
                    next_toks_noenv
                    and next_toks_noenv[0] in SHELL_RUNNERS
                    and "-c" not in next_toks_noenv
                ):
                    if head in ("echo", "printf"):
                        literal = " ".join(toks_noenv[1:])
                        if literal:
                            expand(literal, depth + 1)


HEREDOC_RE = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")


def strip_heredoc_bodies(text):
    """Drop heredoc BODIES (data fed to stdin, e.g. a markdown file written
    via `cat <<'EOF'`) so prose mentioning `docker compose down` is never
    pattern-matched as an invocation (2026-10-28: an alert-healer
    `todo-tool.mjs append <<EOF` was blocked on its markdown body).
    A body is kept when the opening line feeds a shell runner (`bash <<EOF`,
    `... | sh`), since that body IS executed."""
    lines = text.split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        m = HEREDOC_RE.search(line)
        if not m or "<<<" in line:
            continue
        if any(t in SHELL_RUNNERS or t in ("eval", "source", ".") for t in tokenize(line)):
            continue
        dash, _, tag = m.groups()
        while i < len(lines):
            end = lines[i].strip() if dash else lines[i]
            i += 1
            if end == tag:
                break
    return "\n".join(out)


expand(strip_heredoc_bodies(cmd), 0)
digest_file = os.environ.get("SEGMENT_SCRIPT_DIGEST_FILE")
if digest_file and script_digests:
    try:
        with open(digest_file, "w") as f:
            for p in sorted(script_digests):
                f.write("%s:%s\n" % (p, script_digests[p]))
    except OSError:
        pass
for raw, stripped in effective:
    sys.stdout.write(raw.replace("\n", " ") + SOH + stripped.replace("\n", " ") + "\n")
PYEOF
}
