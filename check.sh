#!/usr/bin/env bash
#
# Validate every Sigma rule against the current specification with sigma-cli.
# Requires: pip install -r requirements.txt
#
# Usage: ./check.sh
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"

if ! command -v sigma >/dev/null 2>&1; then
  echo "ERROR: sigma-cli not found. Install it: pip install -r requirements.txt"
  exit 1
fi

echo "== sigma check (full spec validation) =="
# The attacktag validator fetches MITRE ATT&CK data over the network. When that
# is reachable, a plain 'sigma check' validates everything including ATT&CK tags.
if sigma check "$ROOT/rules/" 2>/tmp/sigma_check_err; then
  echo "All rules valid (including ATT&CK tag validation)."
  exit 0
fi

# If the only failure was the network fetch for MITRE data, fall back to the
# full validator set minus the online attacktag validator so the structural
# checks still run.
if grep -q "Failed to load MITRE ATT&CK data" /tmp/sigma_check_err; then
  echo "!! MITRE ATT&CK data not reachable; re-running without the online"
  echo "   attacktag validator (structure/logsource/detection still checked)."
  VALS="$ROOT/.sigma-validators.yml"
  {
    echo "validators:"
    sigma list validators 2>/dev/null \
      | awk -F'|' 'NF>2 {gsub(/^[ \t]+|[ \t]+$/,"",$2);
                         if($2!="" && $2!="attacktag" && $2!="Name") print "  - "$2}'
  } > "$VALS"
  sigma check --validation-config "$VALS" "$ROOT/rules/"
  rc=$?
  rm -f "$VALS"
  echo
  echo "NOTE: ATT&CK tags were not machine-validated (offline). Verify the"
  echo "      attack.* tags against https://attack.mitre.org if needed."
  exit $rc
fi

# Some other real failure.
cat /tmp/sigma_check_err
exit 1
