#!/usr/bin/env bash
# Compatibility entry point for local Unix packaging scripts.
exec python3 "$(dirname "$0")/package.py" "$@"
