#!/usr/bin/env bash
# Project 79 - pytm: a threat model as Python code. One file describes a checkout system; pytm draws its data
# flow diagram and lists the threats that fit each element. Then the model is scoped (assumptions rule out
# what cannot apply) and hardened (the controls the team commits to), and the list shrinks to what is left.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
PY="$HOME/.venvs/pytm/bin/python"
need dot python3
OUT="$(out_dir "$HERE")"
T0=$(date +%s)
r() { python3 "$HERE/tm_report.py" "$@"; }
model() { KBX_MODEL="$1" "$PY" "$HERE/checkout.py" --json "$OUT/$1.json" > "$OUT/$1.log" 2>&1; }

banner "Project 79 - pytm: a threat model as Python code" \
       "A data flow diagram and a threat list from one Python file, then scoped and hardened in code review."
fact "OWASP pytm turns elements (actors, servers, processes, data stores), boundaries and data flows into threats from a library of 100+."
fact "Each threat is a rule over the model's attributes: declare a control, and the threats it answers drop out."

step "0. The model"
check "pytm is installed (setup/install-series2.sh)" test -x "$PY"
note "pytm $("$PY" -c 'import importlib.metadata as m; print(m.version("pytm"))'), Graphviz $(dot -V 2>&1 | awk '{print $5}'). checkout.py, $(wc -l < "$HERE/checkout.py") lines:"
note "  Customer (Internet) -> Web app (DMZ) -> Payment service (internal) -> Orders DB, Receipt mailer, Card processor"
note "  Data: card number (SECRET), order and address (RESTRICTED, PII), session cookie (credentials)"
KBX_MODEL=as-is "$PY" "$HERE/checkout.py" --dfd > "$OUT/dfd.dot" 2>/dev/null
dot -Tpng "$OUT/dfd.dot" -o "$OUT/dfd.png"
note "python checkout.py --dfd | dot -Tpng -> out/dfd.png ($(du -h "$OUT/dfd.png" | cut -f1)): 4 trust boundaries, 6 elements, 5 numbered flows."
check "the data flow diagram was drawn" test -s "$OUT/dfd.png"

step "1. As is: every threat that fits"
model as-is
N1=$(r "$OUT/as-is.json" --count)
note "$N1 threats. $(r "$OUT/as-is.json" --severity)."
note "Per element:"
r "$OUT/as-is.json" --elements | sed 's/^/    /'
note "The Very High ones on the web app:"
r "$OUT/as-is.json" --top "Very High" 6 | sed 's/^/    /'
note "This is a list of questions, not of bugs: each says \"nothing in the model claims to stop this\"."
expect_ge "threats in the as-is model" "$N1" 100

step "2. Scoped: rule out what cannot apply, and say why"
model scoped
N2=$(r "$OUT/scoped.json" --count)
note "Assumption(..., exclude=[threat ids]) on the elements, and the card processor out of scope (inScope=False):"
r "$OUT/scoped.json" --excluded | sed 's/^/    /'
note "$N1 -> $N2 threats. Gone, per element:"
r "$OUT/as-is.json" "$OUT/scoped.json" --diff | sed 's/^/    /'
note "The reasons are in the model, so a reviewer can disagree with one line, not with a spreadsheet."
check "fewer threats once scoped" test "$N2" -lt "$N1"

step "3. Hardened: the controls the team commits to"
model hardened
N3=$(r "$OUT/hardened.json" --count)
note "TLS only, on every service (pytm gives a flow the encryption of the element it reaches), TLS 1.2+ minimum,"
note "input validation and output encoding, authentication and authorization, strong session ids, CSRF tokens,"
note "encryption at rest for the orders database, every channel approved for the data it carries."
note "$N2 -> $N3 threats. What is left:"
r "$OUT/hardened.json" --all | sed 's/^/    /'
note "Left are decisions, not gaps in the list: DE03 asks for a VPN on top of TLS; the checkout form starts in a"
note "browser the shop does not control (AC05, AC23, DE01). Accept each with a written reason, or add a control."
check "fewer threats once hardened" test "$N3" -lt "$N2"
expect_eq "Very High threats left" "$(python3 -c "import json,sys; print(sum(1 for f in json.load(open(sys.argv[1]))['findings'] if f['severity']=='Very High'))" "$OUT/hardened.json")" 0

note "finished in $(( $(date +%s) - T0 ))s; out/dfd.png and the three JSON threat lists are in out/"
summary "Project 79 - pytm"
