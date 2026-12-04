#!/usr/bin/env bash
# One command: build the UI (first time) and start Scam Graph on http://localhost:8000
set -e
cd "$(dirname "$0")"
pip install -q -r requirements.txt
if [ ! -d frontend/dist ]; then (cd frontend && npm install && npm run build); fi
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}"
