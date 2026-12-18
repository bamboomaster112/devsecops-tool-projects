#!/usr/bin/env bash
# Project 26 - Brakeman: what only a Rails-aware scanner finds.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../lib/common.sh
source "$HERE/../lib/common.sh"
need docker jq python3
OUT="$(out_dir "$HERE")"
IMAGE="kbx-brakeman:8.1.1"
T0=$(date +%s)

# brakeman <app dir> <args...>: Brakeman in a container, scanning that Rails app
brakeman() { local d="$1"; shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$d:/app" -w /app "$IMAGE" brakeman -q --no-pager "$@" .
}
table() {  # table <report.json>
  printf '    %-24s %-7s %-42s %s\n' warning confidence location check
  jq -r '.warnings | sort_by(.file, .line)[] | [.warning_type, .confidence, "\(.file):\(.line)", .check_name] | @tsv' "$1" |
    while IFS=$'\t' read -r w c l k; do printf '    %-24s %-7s %-42s %s\n' "$w" "$c" "$l" "$k"; done
}

banner "Project 26 - Brakeman: what only a Rails-aware scanner finds" \
       "A scanner that knows Rails reads your controllers, views, routes and config the way Rails does."
fact "Brakeman was created by Justin Collins in 2010. It needs no running app and no database: it reads the source."
fact "It knows Rails conventions: params is user input, raw turns off escaping, permit! allows every attribute."

step "0. A small orders app with Rails habits that hurt"
cp -r "$HERE/shop" "$HERE/shop-fixed" "$OUT/"
note "Gemfile.lock: rails $(awk '/^    rails \(/{gsub(/[()]/,""); print $2; exit}' "$OUT/shop/Gemfile.lock"), config.load_defaults $(grep -oE 'load_defaults [0-9.]+' "$OUT/shop/config/application.rb" | cut -d' ' -f2)"
grep -nE 'where\(|find\(|permit!|system\(|send\(|redirect_to params' "$OUT/shop/app/controllers/orders_controller.rb" |
  sed -E 's/^([0-9]+): */    orders_controller.rb:\1  /'
grep -nE 'raw |link_to "Customer' "$OUT/shop/app/views/orders/show.html.erb" | sed -E 's/^([0-9]+): */    show.html.erb:\1         /'
docker image inspect "$IMAGE" >/dev/null 2>&1 || quiet docker build -t "$IMAGE" -f "$HERE/brakeman.Dockerfile" "$HERE"
check "the Brakeman image is ready" docker image inspect "$IMAGE"

step "1. Brakeman with its default checks"
brakeman "$OUT/shop" -f json -o /app/brakeman.json >/dev/null 2>&1; rc=$?
mv "$OUT/shop/brakeman.json" "$OUT/report-default.json"
table "$OUT/report-default.json"
note "$(jq '.warnings | length' "$OUT/report-default.json") warnings, Brakeman exit code $rc (3 = warnings found)"
expect_eq "Brakeman exit code" "$rc" 3
expect_eq "warnings with default checks" "$(jq '.warnings | length' "$OUT/report-default.json")" 7

step "2. It reads your config: the open redirect that Rails 7 already blocks"
note "orders_controller.rb:28 has redirect_to params[:return_to], and step 1 did not report it."
note "Brakeman read config/application.rb: load_defaults 7.0 turns on raise_on_open_redirects, so Rails refuses it."
cp -r "$OUT/shop" "$OUT/shop-61" && sed -i 's/load_defaults 7.0/load_defaults 6.1/' "$OUT/shop-61/config/application.rb"
brakeman "$OUT/shop-61" -f json -o /app/brakeman.json >/dev/null 2>&1; mv "$OUT/shop-61/brakeman.json" "$OUT/report-defaults-6.1.json"
jq -r '.warnings[] | select(.warning_type == "Redirect") | "    with load_defaults 6.1: \(.warning_type) (\(.confidence)) at \(.file):\(.line), \(.message)"' "$OUT/report-defaults-6.1.json"
note "A pull request that lowers load_defaults is a security change, and the scanner notices."
expect_eq "Redirect warnings with load_defaults 7.0" "$(jq '[.warnings[] | select(.warning_type == "Redirect")] | length' "$OUT/report-default.json")" 0
expect_eq "Redirect warnings with load_defaults 6.1" "$(jq '[.warnings[] | select(.warning_type == "Redirect")] | length' "$OUT/report-defaults-6.1.json")" 1

step "3. Optional checks: who may see which order?"
brakeman "$OUT/shop" -A -f json -o /app/brakeman.json >/dev/null 2>&1; mv "$OUT/shop/brakeman.json" "$OUT/report-all.json"
jq -r --slurpfile d "$OUT/report-default.json" '[$d[0].warnings[].fingerprint] as $seen | .warnings[] | select(.fingerprint as $f | $seen | index($f) | not) |
       "    \(.warning_type) (\(.confidence))  \(.file):\(.line)  \(.message[0:60])"' "$OUT/report-all.json"
note "Unscoped Find: Order.find(params[:id]) lets any logged-in user open any order (an IDOR)."
note "The Rails way is current_user.orders.find(params[:id]). Brakeman can only guess this, so it is off by default."
expect_eq "Unscoped Find warnings with -A" "$(jq '[.warnings[] | select(.warning_type == "Unscoped Find")] | length' "$OUT/report-all.json")" 2

step "4. In a pull request, fail only on new warnings"
brakeman "$OUT/shop" -f json -o /app/baseline.json >/dev/null 2>&1; mv "$OUT/shop/baseline.json" "$OUT/baseline.json"
python3 - "$OUT/shop/app/controllers/orders_controller.rb" <<'EOF'
import sys
p = sys.argv[1]; s = open(p).read()
s = s.replace("  # GET /orders/:id\n  def show", "  # GET /orders/search?q=gift\n  def search\n"
              "    @orders = Order.where(\"note LIKE '%#{params[:q]}%'\").limit(20)\n  end\n\n  # GET /orders/:id\n  def show")
open(p, "w").write(s)
EOF
note "The pull request adds: def search; Order.where(\"note LIKE '%#{params[:q]}%'\"); end"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$OUT/shop:/app" -v "$OUT/baseline.json:/baseline.json:ro" -w /app "$IMAGE" \
  brakeman -q --no-pager --compare /baseline.json -o /app/compare.json . >/dev/null 2>&1
mv "$OUT/shop/compare.json" "$OUT/compare.json"
jq -r '.new[] | "    new:   \(.warning_type) (\(.confidence)) at \(.file):\(.line)"' "$OUT/compare.json"
note "fixed: $(jq '.fixed | length' "$OUT/compare.json"). The 7 existing warnings stay in the backlog; the gate blocks only what this change adds."
expect_eq "new warnings in the pull request" "$(jq '.new | length' "$OUT/compare.json")" 1

step "5. The fixed app, with every check on"
diff <(sed -n '/def index/,/^  end/p' "$HERE/shop/app/controllers/orders_controller.rb") <(sed -n '/def index/,/^  end/p' "$OUT/shop-fixed/app/controllers/orders_controller.rb") | grep '^[<>]' | sed 's/^/    /'
note "also: current_user.orders.find, permit(:item, :quantity, :note), system(\"zip\", ...) with arguments,"
note "public_send from an allowlist, simple_format and an https-only link in the view, force_ssl, Rails $(awk '/^    rails \(/{gsub(/[()]/,""); print $2; exit}' "$OUT/shop-fixed/Gemfile.lock")"
brakeman "$OUT/shop-fixed" -A -f json -o /app/brakeman.json >/dev/null 2>&1; rc=$?
mv "$OUT/shop-fixed/brakeman.json" "$OUT/report-fixed.json"
note "Brakeman -A on the fixed app: $(jq '.warnings | length' "$OUT/report-fixed.json") warnings, exit code $rc"
expect_eq "warnings in the fixed app with all checks" "$(jq '.warnings | length' "$OUT/report-fixed.json")" 0
expect_eq "Brakeman exit code on the fixed app" "$rc" 0

note "finished in $(( $(date +%s) - T0 ))s; JSON reports are in out/"
summary "Project 26 - Brakeman"
