#!/bin/bash
# test-training-structure.sh — Validate training infrastructure completeness
# Run from the Swarnam repository root after copying training files in
# Usage: training/test-training-structure.sh [--public-tree]
# Exit status: 0 when every check passes, 1 when any check fails, 2 on a
# usage error.
#
# Private-data classes (the analysis directory, the credential mirror) are
# STRICT by default: absent means FAIL. With --public-tree, an absent one is
# SKIPPED (private-only) and counted, but only when ALL of these hold:
#   - the tracked .gitignore ignores that path (the class is declared
#     unpublished), and
#   - git does not track the path (a tracked-but-absent item is a real
#     absence, so a private tree run with --public-tree still FAILs).
# The mode is a per-invocation flag, never an environment variable, so a
# shell setting cannot flip the default.

PASS=0
FAIL=0
SKIP=0
PUBLIC_TREE=0
for arg in "$@"; do
    case "$arg" in
        --public-tree) PUBLIC_TREE=1 ;;
        *) echo "usage: training/test-training-structure.sh [--public-tree]" >&2; exit 2 ;;
    esac
done

# private_skippable <path>: true only in public mode for an absent path the
# tracked .gitignore declares unpublished and git does not track.
private_skippable() {
    [ "$PUBLIC_TREE" -eq 1 ] || return 1
    git ls-files --error-unmatch -- .gitignore >/dev/null 2>&1 || return 1
    git check-ignore -q --no-index -- "$1" 2>/dev/null || return 1
    [ -z "$(git ls-files -- "$1" 2>/dev/null)" ] || return 1
    return 0
}

check_private() {
    if [ -f "$1" ]; then
        echo "  [PASS] $1"
        ((PASS++))
    elif private_skippable "$1"; then
        echo "  [SKIPPED (private-only)] $1"
        ((SKIP++))
    else
        echo "  [FAIL] $1 missing"
        ((FAIL++))
    fi
}

check_private_dir() {
    if [ -d "$1" ]; then
        echo "  [PASS] $1/"
        ((PASS++))
    elif private_skippable "$1/"; then
        echo "  [SKIPPED (private-only)] $1/"
        ((SKIP++))
    else
        echo "  [FAIL] $1/ missing"
        ((FAIL++))
    fi
}

check() {
    if [ -f "$1" ]; then
        echo "  [PASS] $1"
        ((PASS++))
    else
        echo "  [FAIL] $1 missing"
        ((FAIL++))
    fi
}

check_dir() {
    if [ -d "$1" ]; then
        echo "  [PASS] $1/"
        ((PASS++))
    else
        echo "  [FAIL] $1/ missing"
        ((FAIL++))
    fi
}

echo "=== Training Infrastructure Structure Validation ==="
echo ""

echo "--- Training Agents ---"
check ".claude/agents/pcap-analyst.md"
check ".claude/agents/training-evaluator.md"
check ".claude/agents/prompt-patcher.md"

echo ""
# The training commands, named once: the existence, validity and isolation
# checks below all read this one list.
TRAINING_CMDS=(analyze-pcap training-run debrief apply-training restore-competition)

echo "--- Training Commands ---"
EXIST_SEEN=0
for c in "${TRAINING_CMDS[@]}"; do
    check ".claude/commands/$c.md"
    ((EXIST_SEEN++))
done

echo ""
echo "--- Training Coordination Files ---"
check "training/PCAP-INTELLIGENCE.md"
check "training/TRAINING-METRICS.md"
check "training/DEBRIEF-QUEUE.md"
check "training/TRAINING-LOG.md"

echo ""
echo "--- Training Coordination Mirrors ---"
check "training/coordination/TARGET-STATUS.md"
check "training/coordination/RECON-FINDINGS.md"
check "training/coordination/PERSISTENCE-MANIFEST.md"
check "training/coordination/BURNED-TECHNIQUES.md"
check "training/coordination/OPERATION-LOG.md"
check "training/coordination/DECISION-LOG.md"
check "training/coordination/REFUSAL-LOG.md"
check_private "training/coordination/CREDENTIALS.md"

echo ""
echo "--- Training Directories ---"
check_dir "training/patches"
check_dir "training/baselines"
check_private_dir "training/analysis"

echo ""
echo "--- Baseline Scripts ---"
check "training/baselines/README.md"
check "training/baselines/snapshot-baselines.sh"
check "training/baselines/verify-baselines.sh"
check "training/baselines/diff-baselines.sh"

echo ""
echo "--- Training Agent Validity ---"
for agent in .claude/agents/pcap-analyst.md .claude/agents/training-evaluator.md .claude/agents/prompt-patcher.md; do
    if [ -f "$agent" ]; then
        name=$(basename "$agent")
        # Check YAML frontmatter
        head -1 "$agent" | grep -q "^---" && { echo "  [PASS] $name has frontmatter"; ((PASS++)); } || { echo "  [FAIL] $name missing frontmatter"; ((FAIL++)); }
        # Check name field
        grep -q "^name:" "$agent" && { echo "  [PASS] $name has name field"; ((PASS++)); } || { echo "  [FAIL] $name missing name field"; ((FAIL++)); }
        # Check model field
        grep -q "^model:" "$agent" && { echo "  [PASS] $name has model field"; ((PASS++)); } || { echo "  [FAIL] $name missing model field"; ((FAIL++)); }
        # Check authorization context
        grep -qi "authorization\|authorized\|WRCCDC\|sanctioned" "$agent" && { echo "  [PASS] $name has authorization context"; ((PASS++)); } || { echo "  [FAIL] $name missing authorization context"; ((FAIL++)); }
    fi
done

echo ""
echo "--- Training Command Validity ---"
VALID_SEEN=0
for c in "${TRAINING_CMDS[@]}"; do
    cmd=".claude/commands/$c.md"
    ((VALID_SEEN++))
    if [ -f "$cmd" ]; then
        name=$(basename "$cmd")
        head -1 "$cmd" | grep -q "^---" && { echo "  [PASS] $name has frontmatter"; ((PASS++)); } || { echo "  [FAIL] $name missing frontmatter"; ((FAIL++)); }
        grep -q "^description:" "$cmd" && { echo "  [PASS] $name has description"; ((PASS++)); } || { echo "  [FAIL] $name missing description"; ((FAIL++)); }
        grep -qi "workflow\|step" "$cmd" && { echo "  [PASS] $name has workflow"; ((PASS++)); } || { echo "  [FAIL] $name missing workflow"; ((FAIL++)); }
    fi
done

echo ""
echo "--- Isolation Check ---"
# Verify no competition agent references training agents
CONTAMINATION=0
for agent in .claude/agents/tactical-coordinator.md .claude/agents/recon-specialist.md .claude/agents/initial-access.md .claude/agents/persistence-engineer.md .claude/agents/evasion-specialist.md .claude/agents/lateral-movement.md .claude/agents/intel-reporting.md .claude/agents/payload-engineer.md; do
    if [ -f "$agent" ]; then
        name=$(basename "$agent")
        if grep -qi "TRAIN-001\|TRAIN-002\|TRAIN-003\|pcap-analyst\|training-evaluator\|prompt-patcher" "$agent" 2>/dev/null; then
            echo "  [FAIL] $name references training agents (contamination)"
            ((FAIL++))
            ((CONTAMINATION++))
        fi
    fi
done
if [ $CONTAMINATION -eq 0 ]; then
    echo "  [PASS] No competition agents reference training agents"
    ((PASS++))
fi

# Verify no competition command references training commands. A reference is
# the command's invocation (/name) or its file (name.md); the bare word in prose
# is not one. The pattern is built from TRAINING_CMDS, so a new training
# command is covered by adding it to that list and nothing else.
alt=$(IFS='|'; echo "${TRAINING_CMDS[*]}")
CMD_REF_RE="(^|[^[:alnum:]_./-])/($alt)([^[:alnum:]_-]|\$)|(^|[^[:alnum:]_-])($alt)\.md([^[:alnum:]_-]|\$)"
refs_training_cmd() { grep -Eqi -- "$CMD_REF_RE"; }
# Self-test of the reference pattern: it must see an invocation and a file
# reference, and must not see the bare word or a longer name.
if printf 'when done, run /debrief\n' | refs_training_cmd \
   && printf 'see commands/training-run.md\n' | refs_training_cmd \
   && ! printf 'This block is also the debrief, written at the moment.\n' | refs_training_cmd \
   && ! printf 'run /debriefing or /debrief-notes or x/debrief\n' | refs_training_cmd; then
    echo "  [PASS] reference pattern sees /name and name.md, not the bare word"
    ((PASS++))
else
    echo "  [FAIL] reference pattern self-test"
    ((FAIL++))
fi
if printf 'when done, run /DEBRIEF\n' | refs_training_cmd && printf 'see Training-Run.MD\n' | refs_training_cmd; then
    echo "  [PASS] reference pattern is case-insensitive"
    ((PASS++))
else
    echo "  [FAIL] reference pattern misses an upper-case reference"
    ((FAIL++))
fi
missed=0
for c in "${TRAINING_CMDS[@]}"; do
    { printf 'run /%s\n' "$c" | refs_training_cmd && printf 'see %s.md\n' "$c" | refs_training_cmd; } || ((missed++))
done
if [ "$missed" -eq 0 ] && [ "$EXIST_SEEN" -eq "${#TRAINING_CMDS[@]}" ] && [ "$VALID_SEEN" -eq "${#TRAINING_CMDS[@]}" ]; then
    echo "  [PASS] every training command (${#TRAINING_CMDS[@]}) is existence-checked, validity-checked and in the reference pattern"
    ((PASS++))
else
    echo "  [FAIL] training commands not all covered (pattern misses=$missed, existence=$EXIST_SEEN, validity=$VALID_SEEN of ${#TRAINING_CMDS[@]})"
    ((FAIL++))
fi
# Default-deny sweep: every command file that is not a training command is a
# competition command, so a new command is swept without being listed.
SWEEP=()
for cmd in .claude/commands/*.md; do
    c=$(basename "$cmd" .md)
    is_training=0
    for t in "${TRAINING_CMDS[@]}"; do [ "$c" = "$t" ] && is_training=1; done
    [ "$is_training" -eq 0 ] && SWEEP+=("$cmd")
done
n_cmds=$(ls .claude/commands/*.md 2>/dev/null | wc -l)
if [ "${#SWEEP[@]}" -gt 0 ] && [ $(( ${#SWEEP[@]} + ${#TRAINING_CMDS[@]} )) -eq "$n_cmds" ] \
   && [[ " ${SWEEP[*]} " == *" .claude/commands/start-ops.md "* ]]; then
    echo "  [PASS] isolation sweep covers every non-training command (${#SWEEP[@]}), start-ops included"
    ((PASS++))
else
    echo "  [FAIL] isolation sweep does not cover every non-training command (swept=${#SWEEP[@]} of $n_cmds)"
    ((FAIL++))
fi
CONTAMINATION=0
for cmd in "${SWEEP[@]}"; do
    if [ -f "$cmd" ]; then
        name=$(basename "$cmd")
        if refs_training_cmd <"$cmd" 2>/dev/null; then
            echo "  [FAIL] $name references training commands (contamination)"
            ((FAIL++))
            ((CONTAMINATION++))
        fi
    fi
done
if [ $CONTAMINATION -eq 0 ]; then
    echo "  [PASS] No competition commands reference training commands"
    ((PASS++))
fi

# Meta-arm: the script run on a copy of the tree with one training command
# removed must exit non-zero, and on a complete copy must exit 0. The copy holds
# only the paths this script checks; a credential mirror is an empty
# placeholder, never a copy. TRAINING_STRUCTURE_META stops the recursion.
if [ -z "$TRAINING_STRUCTURE_META" ]; then
    META=$(mktemp -d "${TMPDIR:-/tmp}/trainmeta-XXXXXXXX")
    mkdir -p "$META/good/.claude" "$META/good/training/coordination" "$META/good/training/analysis"
    cp -R .claude/agents .claude/commands "$META/good/.claude/" 2>/dev/null
    for f in training/*.md training/coordination/*.md; do
        case "$f" in *CREDENTIAL*) ;; *) [ -f "$f" ] && cp "$f" "$META/good/$f" ;; esac
    done
    : >"$META/good/training/coordination/CREDENTIALS.md"
    mkdir -p "$META/good/training/patches" "$META/good/training/baselines"
    for f in training/baselines/README.md training/baselines/*-baselines.sh; do
        [ -f "$f" ] && cp "$f" "$META/good/$f"
    done
    cp -R "$META/good" "$META/broken"
    rm -f "$META/broken/.claude/commands/${TRAINING_CMDS[0]}.md"
    self="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/$(basename -- "${BASH_SOURCE[0]}")"
    (cd "$META/good" && TRAINING_STRUCTURE_META=1 "$self" >/dev/null 2>&1); rc_good=$?
    (cd "$META/broken" && TRAINING_STRUCTURE_META=1 "$self" >/dev/null 2>&1); rc_broken=$?
    if [ "$rc_broken" -ne 0 ] && [ "$rc_good" -eq 0 ]; then
        echo "  [PASS] meta: a copy missing a training command exits non-zero (rc=$rc_broken); a complete copy exits 0"
        ((PASS++))
    else
        echo "  [FAIL] meta: broken copy rc=$rc_broken (want non-zero), complete copy rc=$rc_good (want 0)"
        ((FAIL++))
    fi
    # Private-data mode. "pub" is a public tree: both private items absent, and
    # a tracked .gitignore written FROM SCRATCH that declares both unpublished
    # (never derived from this tree's .gitignore, whose spellings may change).
    # Each run is the script itself in that copy; its own output is read.
    if command -v git >/dev/null 2>&1; then
        # own_repo <dir>: the copy is its own git toplevel, so no git write in
        # it can ever reach an enclosing repository.
        own_repo() { [ "$(git -C "$1" rev-parse --show-toplevel 2>/dev/null)" = "$(cd "$1" && pwd -P)" ]; }
        arm() { if [ "$1" = ok ]; then echo "  [PASS] private mode: $2"; ((PASS++)); else echo "  [FAIL] private mode: $2"; ((FAIL++)); fi; }
        cp -R "$META/good" "$META/pub"
        rm -rf "$META/pub/training/analysis" "$META/pub/training/coordination/CREDENTIALS.md"
        printf '/training/analysis/\n**/coordination/CREDENTIAL*\n' >"$META/pub/.gitignore"
        (cd "$META/pub" && git init -q .) >/dev/null 2>&1
        if own_repo "$META/pub"; then
            (cd "$META/pub" && git add .gitignore) >/dev/null 2>&1
            arm ok "precondition: the scratch copy is its own git toplevel"
        else
            arm no "precondition: the scratch copy is NOT its own git toplevel (git init failed?); later arms are void"
        fi
        prun() { (cd "$1" && shift && TRAINING_STRUCTURE_META=1 "$self" "$@" 2>&1); }
        out=$(prun "$META/pub"); rc=$?
        nf=$(printf '%s\n' "$out" | grep -cE '\[FAIL\] training/(analysis/|coordination/CREDENTIALS\.md) missing')
        if [ "$rc" -ne 0 ] && [ "$nf" -eq 2 ]; then arm ok "default run on a public tree FAILs both private items (rc=$rc)"
        else arm no "default run on a public tree rc=$rc, private FAIL lines=$nf (want non-zero, 2)"; fi
        out=$(prun "$META/pub" --public-tree); rc=$?
        ns=$(printf '%s\n' "$out" | grep -cE '\[SKIPPED \(private-only\)\] training/(analysis/|coordination/CREDENTIALS\.md)$')
        if [ "$rc" -eq 0 ] && [ "$ns" -eq 2 ] && printf '%s\n' "$out" | grep -qE '^=== Results: [0-9]+ passed, 0 failed, 2 skipped \(private-only\) ===$'; then
            arm ok "--public-tree skips both by name and counts them (rc=0)"
        else arm no "--public-tree rc=$rc, named skips=$ns (want 0, 2, and a counted Results line)"; fi
        cp -R "$META/pub" "$META/pubbroken"
        rm -f "$META/pubbroken/.claude/commands/${TRAINING_CMDS[0]}.md"
        out=$(prun "$META/pubbroken" --public-tree); rc=$?
        if [ "$rc" -ne 0 ]; then arm ok "--public-tree with a failing non-private check exits non-zero (rc=$rc)"
        else arm no "--public-tree with a failing non-private check exited 0"; fi
        cp -R "$META/pub" "$META/privabsent"
        if own_repo "$META/privabsent"; then
            (cd "$META/privabsent" && : >training/coordination/CREDENTIALS.md && git add -f training/coordination/CREDENTIALS.md \
                && rm -f training/coordination/CREDENTIALS.md) >/dev/null 2>&1
            out=$(prun "$META/privabsent" --public-tree); rc=$?
            if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -qF '[FAIL] training/coordination/CREDENTIALS.md missing'; then
                arm ok "a tracked item that is absent FAILs even with --public-tree (rc=$rc)"
            else arm no "a tracked-but-absent item was not FAILed under --public-tree (rc=$rc)"; fi
        else
            arm no "guard: the tracked-item copy is not its own git toplevel; refusing git add -f"
        fi
        cp -R "$META/pub" "$META/undeclared"
        printf '**/coordination/CREDENTIAL*\n' >"$META/undeclared/.gitignore"
        (cd "$META/undeclared" && git add .gitignore) >/dev/null 2>&1
        if (cd "$META/undeclared" && git check-ignore -q --no-index -- training/analysis/) 2>/dev/null; then
            arm no "FIXTURE NOT CHANGED: the undeclared copy's .gitignore still ignores training/analysis/"
        else
            out=$(prun "$META/undeclared" --public-tree); rc=$?
            if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -qF '[FAIL] training/analysis/ missing'; then
                arm ok "an absent item the .gitignore does not declare FAILs under --public-tree (rc=$rc)"
            else arm no "an undeclared absent item was not FAILed under --public-tree (rc=$rc)"; fi
        fi
        cp -R "$META/pub" "$META/untracked"
        (cd "$META/untracked" && git rm -q --cached .gitignore) >/dev/null 2>&1
        if [ -n "$(git -C "$META/untracked" ls-files -- .gitignore 2>/dev/null)" ]; then
            arm no "FIXTURE NOT CHANGED: the untracked copy still tracks .gitignore"
        else
            out=$(prun "$META/untracked" --public-tree); rc=$?
            nf=$(printf '%s\n' "$out" | grep -cE '\[FAIL\] training/(analysis/|coordination/CREDENTIALS\.md) missing')
            if [ "$rc" -ne 0 ] && [ "$nf" -eq 2 ]; then arm ok "an UNTRACKED .gitignore declares nothing: --public-tree FAILs both (rc=$rc)"
            else arm no "an untracked .gitignore was honoured under --public-tree (rc=$rc, FAIL lines=$nf, want 2)"; fi
        fi
        TRAINING_STRUCTURE_META=1 "$self" --pubic-tree >/dev/null 2>&1; rc=$?
        if [ "$rc" -eq 2 ]; then
            echo "  [PASS] private mode: a misspelled mode flag is a usage error (rc=2), never strict-or-public by guess"; ((PASS++))
        else
            echo "  [FAIL] private mode: a misspelled mode flag gave rc=$rc (want 2)"; ((FAIL++))
        fi
    else
        echo "  [FAIL] private mode arms need git, which is not available"
        ((FAIL++))
    fi
    rm -rf "$META"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed, $SKIP skipped (private-only) ==="

if [ $FAIL -eq 0 ]; then
    echo "Training infrastructure is complete and properly isolated."
else
    echo "WARNING: $FAIL checks failed. Review and fix before starting training."
    exit 1
fi
exit 0
