#!/usr/bin/env bash
# ============================================================================
# tcpSentinel Installer
# ============================================================================
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

INSTALL_DIR="/opt/tcpsentinel"
CONFIG_DIR="/etc/tcpsentinel"
LOG_DIR="/var/log/tcpsentinel"
SERVICE_FILE="/etc/systemd/system/tcpsentinel.service"

info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*"; exit 1; }

# Must be root
[[ $EUID -eq 0 ]] || error "This installer must be run as root (use sudo)."

# Check dependencies
info "Checking dependencies..."
command -v python3 >/dev/null 2>&1 || error "Python 3 is required but not found."
command -v tcpdump >/dev/null 2>&1 || {
    warn "tcpdump not found — installing..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq && apt-get install -y -qq tcpdump
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y tcpdump
    elif command -v yum >/dev/null 2>&1; then
        yum install -y tcpdump
    elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --noconfirm tcpdump
    else
        error "Could not install tcpdump automatically. Please install it manually."
    fi
}

# Python version check
PY_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
PY_MAJOR=$(echo "$PY_VERSION" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VERSION" | cut -d. -f2)
if [[ "$PY_MAJOR" -lt 3 ]] || { [[ "$PY_MAJOR" -eq 3 ]] && [[ "$PY_MINOR" -lt 11 ]]; }; then
    error "Python 3.11+ required (found $PY_VERSION)."
fi
info "Python $PY_VERSION ✓"

# Install Python packages
info "Installing Python dependencies..."
pip3 install --quiet pyyaml colorama 2>/dev/null || {
    warn "pip3 not found or failed — trying with apt..."
    apt-get install -y -qq python3-yaml python3-colorama 2>/dev/null || true
}

# Create directories
info "Creating directories..."
mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$LOG_DIR"

# Copy files
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info "Installing tcpsentinel.py → $INSTALL_DIR/"
cp "$SCRIPT_DIR/tcpsentinel.py" "$INSTALL_DIR/tcpsentinel.py"
chmod 755 "$INSTALL_DIR/tcpsentinel.py"

# Symlink for easy CLI use
ln -sf "$INSTALL_DIR/tcpsentinel.py" /usr/local/bin/tcpsentinel
info "Symlinked /usr/local/bin/tcpsentinel"

# Config
if [[ ! -f "$CONFIG_DIR/config.yaml" ]]; then
    cp "$SCRIPT_DIR/config.yaml" "$CONFIG_DIR/config.yaml"
    info "Installed default config → $CONFIG_DIR/config.yaml"
else
    warn "Config already exists at $CONFIG_DIR/config.yaml — not overwriting."
    cp "$SCRIPT_DIR/config.yaml" "$CONFIG_DIR/config.yaml.new"
    info "New default saved as $CONFIG_DIR/config.yaml.new for reference."
fi

# systemd service
info "Installing systemd service..."
cp "$SCRIPT_DIR/tcpsentinel.service" "$SERVICE_FILE"
systemctl daemon-reload
info "Service installed. Enable with: systemctl enable --now tcpsentinel"

# Done
echo ""
echo -e "${GREEN}╔═══════════════════��══════════════════════════════════╗${NC}"
echo -e "${GREEN}║  tcpSentinel installed successfully!                 ║${NC}"
echo -e "${GREEN}╠══════════════════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║  Quick Start:                                       ║${NC}"
echo -e "${GREEN}║    sudo tcpsentinel start        (foreground)       ║${NC}"
echo -e "${GREEN}║    sudo systemctl start tcpsentinel  (daemon)       ║${NC}"
echo -e "${GREEN}║    tcpsentinel status                               ║${NC}"
echo -e "${GREEN}║    tcpsentinel tail                                 ║${NC}"
echo -e "${GREEN}║                                                     ║${NC}"
echo -e "${GREEN}║  Config: /etc/tcpsentinel/config.yaml               ║${NC}"
echo -e "${GREEN}║  Logs:   /var/log/tcpsentinel/alerts.log            ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════╝${NC}"