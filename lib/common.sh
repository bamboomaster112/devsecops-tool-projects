# Shared helpers for every project: headings, PASS/FAIL checks and a summary line.
# Source it from a project script:   source "$(dirname "$0")/../lib/common.sh"
# shellcheck shell=bash

# Series 2 binaries live in ~/.kbx/bin and Python tools (Semgrep, Checkov, Bandit, ...) in a venv.
export PATH="$HOME/.kbx/bin:$HOME/.venvs/devsecops/bin:$HOME/.local/bin:$PATH"

KBX_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KBX_PASS=0
KBX_FAIL=0

if [[ -t 1 ]]; then
  C_CYAN=$'\033[1;36m'; C_GREEN=$'\033[1;32m'; C_RED=$'\033[1;31m'
  C_YELLOW=$'\033[1;33m'; C_DIM=$'\033[2m'; C_OFF=$'\033[0m'
else
  C_CYAN=''; C_GREEN=''; C_RED=''; C_YELLOW=''; C_DIM=''; C_OFF=''
fi

banner() {  # banner "<project title>" "<one-line idea>"
  printf '\n%s%s%s\n%s%s%s\n' "$C_CYAN" "$1" "$C_OFF" "$C_DIM" "$2" "$C_OFF"
}
# Guided mode: KBX_PAUSE=1 ./NN-project/run.sh waits for Enter before each step and starts
# the step on a clean screen, so you can read (or screenshot) one step at a time.
guided() { [[ -n "${KBX_PAUSE:-}" && -t 0 && -t 1 ]]; }
page() {  # guided mode only: wait for Enter, then clear the screen
  # KBX_SCREENS=1 (used by setup/record-screens.sh): mark the page break in the output instead of waiting
  if [[ -n "${KBX_SCREENS:-}" ]]; then printf '\n@@KBX-PAGE@@\n'; return; fi
  if guided; then
    read -r -p "${C_DIM}-- press Enter to continue --${C_OFF}" _
    clear
  fi
}
step() { page; printf '\n%s==> %s%s\n' "$C_CYAN" "$*" "$C_OFF"; }
note() { printf '    %s\n' "$*"; }
fact() { printf '    %sFACT%s %s\n' "$C_YELLOW" "$C_OFF" "$*"; }
pass() { KBX_PASS=$((KBX_PASS + 1)); printf '  %sPASS%s %s\n' "$C_GREEN" "$C_OFF" "$*"; }
fail() { KBX_FAIL=$((KBX_FAIL + 1)); printf '  %sFAIL%s %s\n' "$C_RED" "$C_OFF" "$*"; }

# check "<message>" <command...>  -> PASS when the command succeeds
check() {
  local msg="$1"; shift
  if "$@"; then pass "$msg"; else fail "$msg"; fi
}

# expect_eq "<message>" <actual> <expected>
expect_eq() {
  if [[ "$2" == "$3" ]]; then pass "$1 ($2)"; else fail "$1 (got '$2', expected '$3')"; fi
}

# expect_ge "<message>" <actual> <minimum>
expect_ge() {
  if [[ "$2" =~ ^[0-9]+$ ]] && (( $2 >= $3 )); then pass "$1 ($2)"; else fail "$1 (got '$2', expected at least $3)"; fi
}

# quiet <command...>: run a command for its exit code only
quiet() { "$@" >/dev/null 2>&1; }

# jqt <filter> <file>: true when the jq filter produces a truthy result (prints nothing)
jqt() { jq -e "$@" >/dev/null 2>&1; }

need() {  # need <command...>  -> stop early with a hint when a tool is missing
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || {
      echo "missing command: $c (run ./setup/install-extras.sh and ./setup/install-series2.sh)" >&2
      exit 2
    }
  done
}

# Each project writes everything it generates to <project>/out (ignored by git).
out_dir() {
  local dir="$1/out"
  rm -rf "$dir" && mkdir -p "$dir"
  printf '%s' "$dir"
}

# Random lowercase hex, used to build fake secrets at run time so the repo itself
# never contains anything that looks like a credential.
rand_hex() { python3 -c "import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))" "${1:-16}"; }
rand_alnum() {
  python3 -c "import secrets,string,sys; a=string.ascii_letters+string.digits; print(''.join(secrets.choice(a) for _ in range(int(sys.argv[1]))))" "${1:-36}"
}

# The job image for the Series 2 CI labs (Gitea Actions runner and act), built once on this box.
KBX_CI_IMAGE="${KBX_CI_IMAGE:-kbx-ci:1}"
ensure_ci_image() {
  docker image inspect "$KBX_CI_IMAGE" >/dev/null 2>&1 && return 0
  echo "    building the job image $KBX_CI_IMAGE (first run only)"
  docker build -q -t "$KBX_CI_IMAGE" "$KBX_ROOT/lib/ci-image" >/dev/null
}

# Tool containers run as the current user, so files they write in out/ stay removable.
# KBX_DOCKER_EXTRA adds `docker run` flags; it is empty on the KodeBox and only needed on a
# network that forces a proxy (for example "--network host -e HTTPS_PROXY=...").
read -ra KBX_DOCKER_EXTRA_ARGS <<< "${KBX_DOCKER_EXTRA:-}"
in_container() {  # in_container <image> <command...>   (runs in the current directory)
  local image="$1"; shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp "${KBX_DOCKER_EXTRA_ARGS[@]}" \
    -v "$PWD:/w" -w /w "$image" "$@"
}
in_node() {  # in_node <command...>: Node and npm from the job image (KBX_NODE_ON_HOST=1: this machine's)
  if [[ -n "${KBX_NODE_ON_HOST:-}" ]]; then
    env npm_config_update_notifier=false npm_config_fund=false "$@"
  else
    in_container "$KBX_CI_IMAGE" env npm_config_update_notifier=false npm_config_fund=false "$@"
  fi
}

summary() {  # summary "<project name>"  -> prints the tally, returns non-zero on any FAIL
  local color="$C_GREEN"
  (( KBX_FAIL > 0 )) && color="$C_RED"
  printf '\n%s%s: %d passed, %d failed%s\n' "$color" "$1" "$KBX_PASS" "$KBX_FAIL" "$C_OFF"
  (( KBX_FAIL == 0 ))
}
