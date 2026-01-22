#!/bin/bash
# setup.sh - Automatisches Setup des Spam-Filter-Systems

set -e

echo "================================================"
echo "Multi-Layer Spam Filter - Setup"
echo "================================================"
echo

# Farben für Output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Python-Version prüfen
echo -e "${YELLOW}[1/6]${NC} Checking Python version..."
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 ist nicht installiert!"
    exit 1
fi
PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
echo "✅ Python $PYTHON_VERSION gefunden"
echo

# Virtuelle Umgebung erstellen
echo -e "${YELLOW}[2/6]${NC} Creating virtual environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo "✅ Virtual environment erstellt"
else
    echo "✅ Virtual environment existiert bereits"
fi
source venv/bin/activate
echo

# Dependencies installieren
echo -e "${YELLOW}[3/6]${NC} Installing Python dependencies..."
pip install --upgrade pip > /dev/null 2>&1
pip install flask redis dnspython requests > /dev/null 2>&1
echo "✅ Dependencies installiert"
echo

# Datenbank initialisieren
echo -e "${YELLOW}[4/6]${NC} Initializing database..."
python3 << EOF
from spam_filter_framework import SpamFilterPipeline
spam_filter = SpamFilterPipeline()
print("✅ Datenbank initialisiert")
EOF
echo

# Redis prüfen/starten (optional)
echo -e "${YELLOW}[5/6]${NC} Checking Redis..."
if command -v redis-cli &> /dev/null; then
    if redis-cli ping > /dev/null 2>&1; then
        echo "✅ Redis läuft"
    else
        echo "⚠️  Redis installiert aber nicht aktiv"
        echo "   Starten mit: redis-server"
    fi
else
    echo "⚠️  Redis nicht installiert (optional für Rspamd-Integration)"
    echo "   Installation: sudo apt-get install redis-server"
fi
echo

# Ollama prüfen (optional)
echo -e "${YELLOW}[6/6]${NC} Checking Ollama (LLM)..."
if command -v ollama &> /dev/null; then
    echo "✅ Ollama installiert"
    echo "   Modell herunterladen: ollama pull llama2"
    echo "   Server starten: ollama serve"
else
    echo "⚠️  Ollama nicht installiert (optional für KI-Features)"
    echo "   Installation: https://ollama.ai/download"
fi
echo

# Zusammenfassung
echo "================================================"
echo -e "${GREEN}Setup abgeschlossen!${NC}"
echo "================================================"
echo
echo "Nächste Schritte:"
echo
echo "1. Demo ausführen:"
echo "   python3 spam_filter_framework.py"
echo
echo "2. HTTP API starten:"
echo "   python3 rspamd_integration.py --http"
echo
echo "3. Mit LLM (falls Ollama läuft):"
echo "   python3 rspamd_integration.py --http --llm http://localhost:11434/api/generate"
echo
echo "4. Docker Deployment:"
echo "   docker-compose up -d"
echo
echo "Dokumentation: siehe README.md"
echo
