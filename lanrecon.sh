#!/usr/bin/env bash
set -u

LANRECON_VERSION="0.7.1"
LANRECON_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LANRECON_PYTHON=""

CYAN='\033[1;36m'
BLUE='\033[1;34m'
GREEN='\033[1;32m'
RED='\033[1;31m'
RESET='\033[0m'

find_python() {
  local candidate
  for candidate in "${LANRECON_ROOT}/.venv/bin/python" python3 python; do
    if [[ "${candidate}" == */* ]]; then
      [[ -x "${candidate}" ]] || continue
    elif ! command -v "${candidate}" >/dev/null 2>&1; then
      continue
    fi
    if "${candidate}" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
      LANRECON_PYTHON="${candidate}"
      return 0
    fi
  done
  return 1
}

run_lanrecon() {
  printf '\n%b[LANRecon Pro v%s]%b\n' "${GREEN}" "${LANRECON_VERSION}" "${RESET}"
  "${LANRECON_PYTHON}" -m lanrecon_pro --output-dir "${LANRECON_ROOT}/reports" "$@"
}

inspect_device() {
  local target
  read -r -p "Private device IP: " target
  if [[ -z "${target}" ]]; then
    printf '%b[ERROR] No device IP was entered.%b\n' "${RED}" "${RESET}" >&2
    return 2
  fi
  run_lanrecon --inspect "${target}" --top-ports 200 --os-detect --trace-routes --share-enum --web-check --graph
}

if ! find_python; then
  printf '%b[ERROR] Python 3.10 or newer was not found.%b\n' "${RED}" "${RESET}" >&2
  printf 'Create the environment with: python3 -m venv .venv && .venv/bin/python -m pip install -e .\n' >&2
  exit 1
fi

if (( $# > 0 )); then
  run_lanrecon "$@"
  exit $?
fi

while true; do
  clear
  printf '%b================================================================%b\n' "${CYAN}" "${RESET}"
  printf '%b                 LANRecon Pro v%s%b\n' "${CYAN}" "${LANRECON_VERSION}" "${RESET}"
  printf '%b       Authorized LAN Inventory and Defensive Risk Mapping%b\n' "${BLUE}" "${RESET}"
  printf '%b================================================================%b\n\n' "${CYAN}" "${RESET}"
  cat <<'MENU'
 [1] Guided inspection
 [2] This Linux endpoint - no Nmap
 [3] Local subnet ARP/MAC map - no Nmap
 [4] Advanced subnet assessment (asks before Nmap)
 [5] Inspect one private device
 [6] Show command-line help
 [7] Passive monitor - no active scanning
 [8] List capture interfaces
 [9] Authorized ARP assessment - validation-only dry run
 [10] Authorized ARP assessment - active, bounded run
 [11] ARP restoration-only recovery
 [0] Exit
MENU
  printf '\n'
  read -r -p "Select an option: " choice
  case "${choice}" in
    1) run_lanrecon --auto ;;
    2) run_lanrecon --auto --scope endpoint --no-nmap ;;
    3) run_lanrecon --auto --scope subnet --no-nmap --graph ;;
    4) run_lanrecon --auto --scope subnet --top-ports 200 --os-detect --trace-routes --share-enum --web-check --graph ;;
    5) inspect_device ;;
    6) run_lanrecon --help ;;
    7) run_lanrecon --sniff-only --live-dashboard --graph ;;
    8) run_lanrecon --list-interfaces ;;
    9) run_lanrecon --authorized-arp-assessment --arp-dry-run ;;
    10) run_lanrecon --authorized-arp-assessment ;;
    11) run_lanrecon --arp-restore-only ;;
    0) exit 0 ;;
    *) printf '%bUnknown selection.%b\n' "${RED}" "${RESET}" ;;
  esac
  printf '\nPress Enter to return to the menu.'
  read -r
done
