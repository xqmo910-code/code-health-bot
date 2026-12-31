#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════
# Code Health Bot API — Linux/macOS başlatma scripti
# ═══════════════════════════════════════════════════════════════════
#
# Kullanım:
#   ./run_api.sh                      # .env varsa onu kullanarak başlat
#   ./run_api.sh --port 9000          # özel port
#   ./run_api.sh --reload             # hot-reload (geliştirme)
#
# .env dosyası yoksa .env.example'dan kopyalar.
# Windows için: run_api.bat
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ── Python yorumlayıcısını seç (.venv öncelikli) ───────────────────
if [ -x "$SCRIPT_DIR/.venv/bin/python3" ]; then
    PYTHON_BIN="$SCRIPT_DIR/.venv/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python)"
else
    echo "❌ Python 3 bulunamadı."
    exit 1
fi

# ── .env yükle ────────────────────────────────────────────────────
if [ ! -f .env ]; then
    if [ -f .env.example ]; then
        echo "⚠️  .env bulunamadı. .env.example'dan kopyalanıyor..."
        cp .env.example .env
        echo "📝 .env dosyasını düzenleyip API key'inizi girin: nano .env"
        if [ -t 0 ]; then
            echo "   En kolay yol: https://openrouter.ai/keys → key al → .env'e yapıştır"
            echo ""
            read -rp "Devam etmek için ENTER (önce .env'i düzenleyin) veya CTRL+C"
        fi
    fi
fi

# .env'i CRLF güvenli ve bash syntax hatasına düşmeden yükle
if [ -f .env ]; then
    set -a
    while IFS= read -r raw_line || [ -n "$raw_line" ]; do
        line="${raw_line%$'\r'}"
        line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if [ -z "$line" ] || [[ "$line" == \#* ]] || [[ "$line" != *=* ]]; then
            continue
        fi
        key="${line%%=*}"
        val="${line#*=}"
        key="$(printf '%s' "$key" | sed 's/[[:space:]]*$//')"
        val="$(printf '%s' "$val" | sed 's/^[[:space:]]*//')"
        # Baştaki ve sondaki tırnakları temizle
        if [[ "$val" == \"*\" && "$val" == *\" ]]; then
            val="${val:1:${#val}-2}"
        elif [[ "$val" == \'*\' && "$val" == *\' ]]; then
            val="${val:1:${#val}-2}"
        fi
        if [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] && [ -z "${!key+x}" ]; then
            export "$key=$val"
        fi
    done < .env
    set +a
    echo "✅ .env yüklendi"
    echo "   Provider : ${LLM_PROVIDER:-custom}"
    echo "   Model    : ${LLM_MODEL:-(belirtilmedi)}"
fi

# ── Argümanları işle ──────────────────────────────────────────────
HOST="${API_HOST:-127.0.0.1}"
PORT="${API_PORT:-8000}"
RELOAD=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port|-p) PORT="$2"; shift 2 ;;
        --host|-h) HOST="$2"; shift 2 ;;
        --reload)  RELOAD="--reload"; shift ;;
        *) echo "❌ Bilinmeyen argüman: $1"; exit 1 ;;
    esac
done

# ── Başlat ────────────────────────────────────────────────────────
IS_REMOTE=0
case "$HOST" in
    127.0.0.1|localhost|::1|\[::1\]) IS_REMOTE=0 ;;
    *) IS_REMOTE=1 ;;
esac

HAS_VALID_KEY=0
if [ -n "${CODE_HEALTH_API_KEY:-}" ] && [[ "${CODE_HEALTH_API_KEY}" != *your-* ]] && [[ "${CODE_HEALTH_API_KEY}" != *your_* ]] && [[ "${CODE_HEALTH_API_KEY}" != change-me* ]]; then
    HAS_VALID_KEY=1
elif [ -n "${API_KEY:-}" ] && [[ "${API_KEY}" != *your-* ]] && [[ "${API_KEY}" != *your_* ]] && [[ "${API_KEY}" != change-me* ]]; then
    HAS_VALID_KEY=1
fi

if [ "$IS_REMOTE" -eq 1 ] && [ "$HAS_VALID_KEY" -eq 0 ]; then
    echo "❌ Güvenlik hatası: Loopback (127.0.0.1) dışına bağlanırken güçlü bir API_KEY ayarlanmalıdır."
    echo "   .env dosyasında API_KEY belirleyin veya --host 127.0.0.1 kullanın."
    exit 1
fi

if [ "$HAS_VALID_KEY" -eq 0 ] && [ "${API_ALLOW_UNAUTHENTICATED:-0}" != "1" ]; then
    API_KEY="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_urlsafe(24))')"
    export API_KEY
    GENERATED_KEY_MSG="$API_KEY"
else
    GENERATED_KEY_MSG="${CODE_HEALTH_API_KEY:-${API_KEY:-}}"
fi

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║  🚀 Code Health Bot API                             ║"
echo "╠══════════════════════════════════════════════════════╣"
echo "║  Adres : http://${HOST}:${PORT}"
echo "║  Doküman: http://${HOST}:${PORT}/docs"
if [ -n "$GENERATED_KEY_MSG" ]; then
    echo "║  API Key (X-API-Key): ${GENERATED_KEY_MSG}"
fi
echo "╚══════════════════════════════════════════════════════╝"
echo ""

if [ -n "$RELOAD" ]; then
    exec "$PYTHON_BIN" -m uvicorn api.server:app \
        --host "$HOST" \
        --port "$PORT" \
        --reload \
        --log-level info
else
    exec "$PYTHON_BIN" -m uvicorn api.server:app \
        --host "$HOST" \
        --port "$PORT" \
        --log-level info
fi
