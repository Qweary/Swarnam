#!/usr/bin/env bash
# vet-cve.sh — 2-second reality check for a CVE sourced from an AI assistant,
# a Discord paste, searchsploit text, or anyone's recommendation that includes
# "use this msf module and this CVE will solve it".
#
# Why this exists: AI tools pattern-match plausible-looking CVE identifiers
# without a lookup backend; fabricated and misattributed CVE identifiers have
# been observed in practice during live engagements.
#
# What it does: looks up the CVE in our local KB (security_cve_vulnerability).
#   - exit 0  = the CVE is in the KB with a good match; details printed
#   - exit 1  = the CVE is NOT in the KB (unknown / fabricated / too new / withdrawn)
#   - exit 2  = usage error
#
# Keyword search, so "CVE-YYYY-N..." is the right form. Case-insensitive.
#
# Usage:
#   vet-cve.sh CVE-2017-0144
#   vet-cve.sh CVE-2024-4577 'php cgi'   # add context words to disambiguate
#
# Not a vulnerability oracle. A hit here means "someone wrote this CVE down and
# a human might have checked it". Still read the result before acting.

set -u
KB="${SWARNAM_KB:-$(cd "$(dirname "$0")/../.." && pwd)/kb/kb.py}"  # KB checkout beside this repo

if [[ $# -lt 1 ]]; then
  echo "usage: $0 CVE-YYYY-NNNNN [extra context words]" >&2
  exit 2
fi

cve="$1"
shift || true
extra="$*"

# Normalise: strip surrounding junk, uppercase CVE prefix, keep digits.
cve_norm=$(printf '%s' "$cve" | tr '[:lower:]' '[:upper:]' | grep -oE 'CVE-[0-9]{4}-[0-9]{4,7}' | head -1)
if [[ -z $cve_norm ]]; then
  echo "vet-cve.sh: '$cve' is not a well-formed CVE identifier (want CVE-YYYY-NNNNN)" >&2
  exit 2
fi

query="$cve_norm${extra:+ $extra}"
# -n 3 keeps the hit count small; the first result is normally the catalog entry if it exists.
out=$(python3 -I "$KB" query security_cve_vulnerability "$query" -n 3 2>&1) || {
  rc=$?
  echo "vet-cve.sh: kb.py failed (rc=$rc)"
  echo "$out"
  exit 1
}

# The strongest possible signal: did any returned document contain the exact CVE
# identifier in its text? KB entries for real CVEs include the identifier in the
# first line (e.g. "CVE-2017-0144: Microsoft SMBv1 Remote Code Execution..."), so
# a grep of the body is more reliable than a relevance threshold — thresholds vary
# with query term count, body grep does not.

if printf '%s\n' "$out" | grep -q 'NO MATCHES'; then
  _state=unknown
elif printf '%s\n' "$out" | grep -qF "$cve_norm"; then
  _state=hit
else
  _state=weak
fi

case $_state in
  hit)
    top_rel=$(printf '%s\n' "$out" | awk '/^--- \[1\] relevance/ {print $4; exit}')
    echo "VET: HIT       $cve_norm   (relevance $top_rel)"
    echo "$out" | sed -n '/^--- \[1\]/,/^SOURCE:/p'
    exit 0 ;;
  weak)
    top_rel=$(printf '%s\n' "$out" | awk '/^--- \[1\] relevance/ {print $4; exit}')
    echo "VET: WEAK      $cve_norm   (keyword hits found but none contain this CVE id; top relevance $top_rel)"
    echo "   The KB matched some of your search words but nothing that actually names $cve_norm."
    echo "   This usually means the CVE isn't in the KB and the matches are coincidental."
    echo "   Confirm against nvd.nist.gov/vuln/detail/$cve_norm before anyone acts on it."
    echo "$out" | sed -n '/^--- \[1\]/,/^SOURCE:/p'
    exit 1 ;;
  unknown)
    cat <<EOF
VET: UNKNOWN   $cve_norm
   This CVE is not present in our KB (security_cve_vulnerability, 3,654 entries,
   CISA Known-Exploited-Vulnerabilities corpus). It may still be a real CVE —
   the KB is not exhaustive — but a tool that confidently cites it as "critical"
   or "high-probability initial access" is making an unverified claim. Confirm
   against nvd.nist.gov/vuln/detail/$cve_norm before anyone acts on it.
EOF
    exit 1 ;;
esac
