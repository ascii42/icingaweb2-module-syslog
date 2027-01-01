#!/usr/bin/env bash
# syslog-satellite-setup.sh
# Interactive installer for Syslog satellite (HTTP forwarding to central server)
# Part of icingaweb2-module-syslog — https://github.com/ascii42/icingaweb2-module-syslog
#
# Run as root on the satellite host:
#   curl -fsSL -u USER:PASS -H "Accept: application/json" "https://CENTRAL/syslog/download/daemon-file?file=syslog-satellite-setup.sh" | bash

set -euo pipefail

INSTALL_DIR="/usr/local/lib/syslog-daemon"
SYSTEMD_DIR="/etc/systemd/system"
RECEIVER_SCRIPT="syslog-receiver.py"
RECEIVER_SERVICE="icinga-syslog-receiver.service"
BEACON_SCRIPT="syslog-beacon.py"
BEACON_SERVICE="icinga-syslog-beacon.service"
BEACON_TIMER="icinga-syslog-beacon.timer"
STATE_DIR="/var/lib/syslog-daemon"

# --- helpers ---
die()  { echo; echo "ERROR: $*" >&2; exit 1; }
info() { echo "  [*] $*"; }
ok()   { echo "  [+] $*"; }

prompt() {
    local var="$1" msg="$2" default="${3:-}"
    local input
    if [[ -n "$default" ]]; then
        read -r -p "    ${msg} [${default}]: " input
        printf -v "$var" '%s' "${input:-$default}"
    else
        while true; do
            read -r -p "    ${msg}: " input
            [[ -n "$input" ]] && break
            echo "    (required — please enter a value)"
        done
        printf -v "$var" '%s' "$input"
    fi
}

prompt_pass() {
    local var="$1" msg="$2"
    local input
    while true; do
        read -r -s -p "    ${msg}: " input
        echo
        [[ -n "$input" ]] && break
        echo "    (required — please enter a value)"
    done
    printf -v "$var" '%s' "$input"
}

# --- root check ---
[[ $EUID -eq 0 ]] || die "Run as root (e.g. sudo bash $0)"

echo ""
echo "========================================"
echo "  Syslog Satellite Setup"
echo "========================================"
echo ""
echo "  Installs the HTTP syslog forwarder and heartbeat beacon on this satellite."
echo "  Requires an IcingaWeb2 user with 'syslog/ingest' and 'syslog/download'"
echo "  permissions on the central server."
echo ""
echo "  Input accepted: UDP syslog port 514, TCP syslog port 514."
echo "  Optional (enabled from master config): TLS TCP, HTTP JSON input (Fluent,"
echo "  Beats, Splunk HEC, GELF), and proxy-forward to external systems."
echo ""

# --- gather config ---
echo "--- Configuration ---"
echo ""

prompt INGEST_BASE_URL "Central server base URL" "https://icinga.example.com/icingaweb2"
prompt ICINGA_USER     "IcingaWeb2 ingest username" "syslog-satellite"
prompt_pass ICINGA_PASS "IcingaWeb2 ingest password"
prompt SATELLITE_ID    "Satellite ID" "$(hostname -s)"

echo ""
echo "  SSL verification: set to 'no' if the central server uses a self-signed"
echo "  certificate (common for internal Icinga setups)."
while true; do
    read -r -p "    Verify SSL certificate? [yes/no] (default: yes): " input
    input="${input:-yes}"
    case "${input,,}" in
        yes|y) VERIFY_SSL="True";  break ;;
        no|n)  VERIFY_SSL="False"; break ;;
        *) echo "    Please enter yes or no" ;;
    esac
done

# Strip trailing slash
INGEST_BASE_URL="${INGEST_BASE_URL%/}"
DOWNLOAD_BASE="${INGEST_BASE_URL}/syslog/download/daemon-file?file="
INGEST_URL="${INGEST_BASE_URL}/syslog/api/ingest"
BEACON_URL="${INGEST_BASE_URL}/syslog/api/beacon"

echo ""
echo "--- Summary ---"
echo ""
echo "  Central URL:   ${INGEST_BASE_URL}"
echo "  Ingest URL:    ${INGEST_URL}"
echo "  Satellite ID:  ${SATELLITE_ID}"
echo "  Verify SSL:    ${VERIFY_SSL}"
echo "  Install dir:   ${INSTALL_DIR}"
echo ""
read -r -p "  Proceed with installation? [y/N] " confirm
[[ "${confirm,,}" == "y" ]] || { echo "Aborted."; exit 0; }
echo ""

# --- dependency checks ---
info "Checking dependencies..."
command -v python3  >/dev/null 2>&1 || die "python3 is not installed"
command -v systemctl >/dev/null 2>&1 || die "systemd/systemctl not found"
command -v curl     >/dev/null 2>&1 || die "curl is not installed"
ok "Dependencies OK"

# --- create directories ---
info "Creating ${INSTALL_DIR} and ${STATE_DIR}..."
mkdir -p "${INSTALL_DIR}" "${STATE_DIR}"
ok "Directories ready"

# --- download scripts ---
info "Downloading scripts from central server..."
for script in "${RECEIVER_SCRIPT}" "${BEACON_SCRIPT}"; do
    info "  ${script}..."
    if ! curl -fsSL -u "${ICINGA_USER}:${ICINGA_PASS}" \
         -H "Accept: application/json" \
         "${DOWNLOAD_BASE}${script}" -o "${INSTALL_DIR}/${script}"; then
        die "Failed to download ${script} — check URL and credentials"
    fi
    chmod +x "${INSTALL_DIR}/${script}"
done
ok "Scripts installed"

# --- configure receiver ---
info "Configuring ${RECEIVER_SCRIPT}..."
sed -i \
    -e "s|^INGEST_URL[ ]*=.*|INGEST_URL   = \"${INGEST_URL}\"|" \
    -e "s|^ICINGA_USER[ ]*=.*|ICINGA_USER  = \"${ICINGA_USER}\"|" \
    -e "s|^ICINGA_PASS[ ]*=.*|ICINGA_PASS  = \"${ICINGA_PASS}\"|" \
    -e "s|^SATELLITE_ID[ ]*=.*|SATELLITE_ID = \"${SATELLITE_ID}\"|" \
    -e "s|^VERIFY_SSL[ ]*=.*|VERIFY_SSL   = ${VERIFY_SSL}|" \
    -e "s|^CONFIG_FILE[ ]*=.*|CONFIG_FILE  = \"${STATE_DIR}/satellite-config.json\"|" \
    "${INSTALL_DIR}/${RECEIVER_SCRIPT}"
ok "${RECEIVER_SCRIPT} configured"

# --- configure beacon ---
info "Configuring ${BEACON_SCRIPT}..."
sed -i \
    -e "s|^BEACON_URL[ ]*=.*|BEACON_URL   = \"${BEACON_URL}\"|" \
    -e "s|^ICINGA_USER[ ]*=.*|ICINGA_USER  = \"${ICINGA_USER}\"|" \
    -e "s|^ICINGA_PASS[ ]*=.*|ICINGA_PASS  = \"${ICINGA_PASS}\"|" \
    -e "s|^SATELLITE_ID[ ]*=.*|SATELLITE_ID = \"${SATELLITE_ID}\"|" \
    -e "s|^VERIFY_SSL[ ]*=.*|VERIFY_SSL   = ${VERIFY_SSL}|" \
    -e "s|^CONFIG_FILE[ ]*=.*|CONFIG_FILE  = \"${STATE_DIR}/satellite-config.json\"|" \
    "${INSTALL_DIR}/${BEACON_SCRIPT}"
ok "${BEACON_SCRIPT} configured"

# --- install systemd units ---
info "Downloading systemd units..."

for unit in "${RECEIVER_SERVICE}" "${BEACON_SERVICE}" "${BEACON_TIMER}"; do
    info "  ${unit}..."
    if ! curl -fsSL -u "${ICINGA_USER}:${ICINGA_PASS}" \
         -H "Accept: application/json" \
         "${DOWNLOAD_BASE}${unit}" -o "${SYSTEMD_DIR}/${unit}"; then
        die "Failed to download ${unit}"
    fi
done

# Update ExecStart paths in service units
sed -i \
    "s|/usr/local/lib/icinga-syslog/syslog-receiver.py|${INSTALL_DIR}/${RECEIVER_SCRIPT}|g" \
    "${SYSTEMD_DIR}/${RECEIVER_SERVICE}"
sed -i \
    "s|/usr/local/lib/icinga-syslog/syslog-beacon.py|${INSTALL_DIR}/${BEACON_SCRIPT}|g" \
    "${SYSTEMD_DIR}/${BEACON_SERVICE}"

ok "Systemd units installed to ${SYSTEMD_DIR}"

# --- enable and start ---
info "Reloading systemd daemon..."
systemctl daemon-reload

info "Starting syslog receiver..."
systemctl enable --now "${RECEIVER_SERVICE}"
systemctl is-active "${RECEIVER_SERVICE}" >/dev/null \
    && ok "Syslog receiver is running" \
    || info "WARNING: receiver may not be running — check: systemctl status ${RECEIVER_SERVICE}"

info "Enabling beacon timer..."
systemctl enable --now "${BEACON_TIMER}"

info "Running initial beacon to pull config from master..."
systemctl start "${BEACON_SERVICE}" 2>/dev/null || true

echo ""
echo "========================================"
echo "  Installation Complete"
echo "========================================"
echo ""
echo "  Satellite ID:  ${SATELLITE_ID}"
echo "  Forwarding to: ${INGEST_URL}"
echo "  Beacon every:  5 minutes (pulls filter rules + features from master)"
echo ""
echo "  Test with syslog:"
echo "    logger -n $(hostname -I | awk '{print $1}') -P 514 --udp 'Test message from satellite'"
echo ""
echo "  Monitor:"
echo "    tail -f /var/log/syslog-receiver.log"
echo "    journalctl -u ${RECEIVER_SERVICE} -f"
echo ""
echo "  View on central server:"
echo "    ${INGEST_BASE_URL}/syslog/config/satellite"
echo ""
echo "  Optional features (enabled from master config via ${INGEST_BASE_URL}/syslog/config/daemon):"
echo "    - HTTP JSON input  (Fluent, Beats, NXLog, Splunk HEC, GELF) on port 8514"
echo "    - TLS TCP syslog   (requires cert/key on this host)"
echo "    - Proxy forward    (relay to QRadar, Splunk, Sentinel, etc.)"
echo "    After enabling on master, restart: systemctl restart ${RECEIVER_SERVICE}"
echo ""
