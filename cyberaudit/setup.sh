#!/bin/bash
# ============================================================
# CyberAudit Pro - Setup Script
# Installs all dependencies and prepares the environment
# ============================================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  ╔═══════════════════════════════════════════╗"
echo "  ║       CyberAudit Pro — Setup Script       ║"
echo "  ╚═══════════════════════════════════════════╝"
echo -e "${NC}"

# Check we're on Linux
if [[ "$OSTYPE" != "linux-gnu"* ]]; then
    echo -e "${RED}[!] This framework is designed for Linux. Exiting.${NC}"
    exit 1
fi

# Check Python 3.8+
python_version=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null || echo "0.0")
required="3.8"
if python3 -c "import sys; exit(0 if sys.version_info >= (3,8) else 1)" 2>/dev/null; then
    echo -e "${GREEN}[✔] Python ${python_version} found${NC}"
else
    echo -e "${RED}[!] Python 3.8+ required. Found: ${python_version}${NC}"
    exit 1
fi

# Install Python dependencies
echo -e "\n${CYAN}[*] Installing Python dependencies...${NC}"
pip3 install -r requirements.txt --quiet --break-system-packages 2>/dev/null || \
    pip3 install -r requirements.txt --quiet

echo -e "${GREEN}[✔] Python dependencies installed${NC}"

# Detect package manager
if command -v apt-get &>/dev/null; then
    PKG_MGR="apt-get"
    PKG_INSTALL="sudo apt-get install -y"
elif command -v dnf &>/dev/null; then
    PKG_MGR="dnf"
    PKG_INSTALL="sudo dnf install -y"
elif command -v yum &>/dev/null; then
    PKG_MGR="yum"
    PKG_INSTALL="sudo yum install -y"
elif command -v pacman &>/dev/null; then
    PKG_MGR="pacman"
    PKG_INSTALL="sudo pacman -S --noconfirm"
else
    echo -e "${YELLOW}[!] Cannot detect package manager. Please install tools manually.${NC}"
    PKG_INSTALL=""
fi

# Install system tools
echo -e "\n${CYAN}[*] Checking system tools...${NC}"

TOOLS=("nmap" "nikto" "sslscan" "curl" "dig" "whois")
MISSING_TOOLS=()

for tool in "${TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        echo -e "${GREEN}[✔] ${tool}${NC}"
    else
        echo -e "${YELLOW}[!] ${tool} not found${NC}"
        MISSING_TOOLS+=("$tool")
    fi
done

if [[ ${#MISSING_TOOLS[@]} -gt 0 && -n "$PKG_INSTALL" ]]; then
    echo -e "\n${CYAN}[*] Installing missing tools: ${MISSING_TOOLS[*]}${NC}"
    
    if [[ "$PKG_MGR" == "apt-get" ]]; then
        sudo apt-get update -qq 2>/dev/null
        for tool in "${MISSING_TOOLS[@]}"; do
            case "$tool" in
                "dig") $PKG_INSTALL dnsutils 2>/dev/null || true ;;
                *)     $PKG_INSTALL "$tool" 2>/dev/null || echo -e "${YELLOW}  [!] Could not install ${tool} - install manually${NC}" ;;
            esac
        done
    fi
fi

# Check optional PDF tools
echo -e "\n${CYAN}[*] Checking PDF generation tools...${NC}"
PDF_OK=false

if command -v weasyprint &>/dev/null; then
    echo -e "${GREEN}[✔] weasyprint (PDF generation)${NC}"
    PDF_OK=true
elif command -v wkhtmltopdf &>/dev/null; then
    echo -e "${GREEN}[✔] wkhtmltopdf (PDF generation)${NC}"
    PDF_OK=true
else
    echo -e "${YELLOW}[!] No PDF generator found. Installing weasyprint...${NC}"
    pip3 install weasyprint --quiet --break-system-packages 2>/dev/null || \
        pip3 install weasyprint --quiet 2>/dev/null || true
    if command -v weasyprint &>/dev/null; then
        PDF_OK=true
        echo -e "${GREEN}[✔] weasyprint installed${NC}"
    else
        echo -e "${YELLOW}[!] PDF generation unavailable. Reports will be HTML only.${NC}"
        echo -e "    Install manually: pip3 install weasyprint"
        echo -e "    Or: sudo apt install wkhtmltopdf"
    fi
fi

# Create directory structure
echo -e "\n${CYAN}[*] Creating directory structure...${NC}"
mkdir -p clients logs reports

echo -e "${GREEN}[✔] Directories created${NC}"

# Set permissions
chmod +x main.py setup.sh 2>/dev/null || true

# Create sample client if no clients exist
if [[ ! -d "clients/sample_client" ]]; then
    echo -e "\n${CYAN}[*] Creating sample client...${NC}"
    python3 -c "
from core.config import Config
from core.client_manager import ClientManager
from datetime import datetime
cfg = Config()
cm = ClientManager(cfg)
cm.save_client('sample_client', {
    'name': 'sample_client',
    'full_name': 'Sample Company Inc.',
    'targets': ['scanme.nmap.org'],
    'contact_email': 'security@samplecompany.com',
    'notes': 'Demo client — scanme.nmap.org is authorized for scanning',
    'created': datetime.now().isoformat(),
    'last_audit': None
})
print('[✔] Sample client created: sample_client')
"
fi

echo -e "\n${GREEN}╔═══════════════════════════════════════════════╗"
echo "║         Setup Complete! Ready to launch.      ║"
echo "╚═══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  Run the framework:  ${CYAN}python3 main.py${NC}"
echo -e "  Quick audit:        ${CYAN}python3 main.py --client sample_client --full${NC}"
echo -e "  List clients:       ${CYAN}python3 main.py --list-clients${NC}"
echo ""
