#!/bin/sh
# Local-only deployment (127.0.0.1). Stop with Ctrl-C.
cd "$(dirname "$0")" && exec python3 app.py serve --port "${PORT:-8765}"
