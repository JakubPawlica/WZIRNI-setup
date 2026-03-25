#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Uruchom jako root: sudo bash $0"
  exit 1
fi

SURICATA_YAML="/etc/suricata/suricata.yaml"
BACKUP_SUFFIX="$(date +%F_%H-%M-%S)"
DEFAULT_PPA="ppa:oisf/suricata-stable"

INTERFACE="${INTERFACE:-}"
HOME_NET="${HOME_NET:-}"

log() {
  echo "[+] $*"
}

warn() {
  echo "[!] $*" >&2
}

fail() {
  echo "[x] $*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "Brak wymaganego polecenia: $1"
}

detect_interface() {
  ip route | awk '/default/ {print $5; exit}'
}

detect_iface_cidr() {
  local iface="$1"
  ip -o -f inet addr show "$iface" | awk '{print $4}' | head -n1
}

calc_network_from_cidr() {
  local cidr="$1"
  python3 - <<PY
import ipaddress
net = ipaddress.ip_interface("${cidr}").network
print(str(net))
PY
}

install_packages() {
  log "Instalacja wymaganych pakietów"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y software-properties-common curl jq python3 gnupg lsb-release ca-certificates

  if ! grep -Rqs "oisf/suricata-stable" /etc/apt/ /etc/apt/sources.list.d/ 2>/dev/null; then
    log "Dodawanie repozytorium ${DEFAULT_PPA}"
    add-apt-repository -y "${DEFAULT_PPA}"
    apt-get update
  else
    log "Repozytorium OISF już istnieje"
  fi

  log "Instalacja Suricaty"
  apt-get install -y suricata jq
}

backup_config() {
  [[ -f "${SURICATA_YAML}" ]] || fail "Nie znaleziono ${SURICATA_YAML}"
  cp "${SURICATA_YAML}" "${SURICATA_YAML}.bak.${BACKUP_SUFFIX}"
  log "Backup zapisany: ${SURICATA_YAML}.bak.${BACKUP_SUFFIX}"
}

patch_suricata_yaml() {
  local iface="$1"
  local homenet="$2"

  log "Aktualizacja ${SURICATA_YAML}"
  python3 - "$SURICATA_YAML" "$iface" "$homenet" <<'PY'
import re
import sys
from pathlib import Path

yaml_path = Path(sys.argv[1])
iface = sys.argv[2]
homenet = sys.argv[3]

text = yaml_path.read_text(encoding="utf-8")

# 1) HOME_NET
home_pattern = re.compile(
    r'(^\s*HOME_NET:\s*)(".*?"|\'.*?\'|\[.*?\]|[^\n#]+)',
    re.M
)
if home_pattern.search(text):
    text = home_pattern.sub(rf'\1"[{homenet}]"', text, count=1)
else:
    raise SystemExit("Nie znalazłem wpisu HOME_NET w suricata.yaml")

# 2) af-packet -> pierwszy interface:
af_packet_pattern = re.compile(
    r'(^af-packet:\s*\n(?:^[ \t].*\n)*)',
    re.M
)

m = af_packet_pattern.search(text)
if not m:
    raise SystemExit("Nie znalazłem sekcji af-packet w suricata.yaml")

block = m.group(1)

iface_pattern = re.compile(r'^(\s*-\s*interface:\s*)(\S+)', re.M)
if iface_pattern.search(block):
    new_block = iface_pattern.sub(rf'\1{iface}', block, count=1)
else:
    # Jeśli sekcja af-packet istnieje, ale nie ma interface, spróbuj dopisać minimalny blok
    lines = block.splitlines()
    if lines and lines[0].strip() == "af-packet:":
        insertion = [
            "  - interface: " + iface,
            "    cluster-id: 99",
            "    cluster-type: cluster_flow",
            "    defrag: yes",
            "    tpacket-v3: yes",
        ]
        new_block = block.rstrip() + "\n" + "\n".join(insertion) + "\n"
    else:
        raise SystemExit("Nie udało się ustawić interfejsu w sekcji af-packet")

text = text.replace(block, new_block, 1)

yaml_path.write_text(text, encoding="utf-8")
PY
}

update_rules() {
  log "Pobieranie reguł"
  suricata-update
}

test_config() {
  log "Test konfiguracji"
  suricata -T -c "${SURICATA_YAML}"
}

restart_service() {
  log "Restart usługi"
  systemctl restart suricata
  systemctl enable suricata >/dev/null 2>&1 || true
}

show_status() {
  log "Status usługi"
  systemctl --no-pager --full status suricata || true

  echo
  log "Ostatnie linie z suricata.log"
  tail -n 20 /var/log/suricata/suricata.log || true

  echo
  log "Ostatnie alerty z eve.json"
  tail -n 20 /var/log/suricata/eve.json || true

  echo
  log "Gotowe. Przydatne komendy:"
  echo "sudo tail -f /var/log/suricata/fast.log"
  echo "sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type==\"alert\")'"
  echo "curl http://testmyids.com"
}

main() {
  require_cmd ip
  require_cmd awk
  require_cmd sed
  require_cmd python3

  install_packages

  if [[ -z "${INTERFACE}" ]]; then
    INTERFACE="$(detect_interface)"
  fi
  [[ -n "${INTERFACE}" ]] || fail "Nie udało się wykryć interfejsu. Uruchom np. INTERFACE=enp1s0 sudo bash $0"

  local_cidr="$(detect_iface_cidr "${INTERFACE}")"
  [[ -n "${local_cidr}" ]] || fail "Nie udało się wykryć adresu IPv4 dla interfejsu ${INTERFACE}"

  if [[ -z "${HOME_NET}" ]]; then
    HOME_NET="$(calc_network_from_cidr "${local_cidr}")"
  fi

  log "Wykryty interfejs: ${INTERFACE}"
  log "Wykryty adres/prefix: ${local_cidr}"
  log "Ustawiany HOME_NET: ${HOME_NET}"

  backup_config
  patch_suricata_yaml "${INTERFACE}" "${HOME_NET}"
  update_rules
  test_config
  restart_service
  show_status
}

main "$@"