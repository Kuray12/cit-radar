# Local development environment (test containers only, not for production).
export CITRADAR_DATABASE_URL="postgresql+psycopg://citradar:citradar@127.0.0.1:25440/${CITRADAR_DB:-citradar_dev}"
export CITRADAR_REDIS_URL="redis://127.0.0.1:26379/0"
export CITRADAR_SECRET_KEY="dev-only-secret-key-0123456789-abcdefghij"
export CITRADAR_COOKIE_SECURE=false CITRADAR_ENVIRONMENT=development PYTHONUTF8=1
export PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.venv/Scripts" && pwd):$PATH"
