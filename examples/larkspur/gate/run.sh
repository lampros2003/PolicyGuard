#!/bin/sh
# The policy gate of this folder, made by policyguard init from ../policy.md.
# Serve it over HTTP: ./run.sh [--state-file STATE.json] [--port 8700] [--shadow]
here=$(dirname "$0")
exec policyguard gate --domain-file "$here/vocabulary.json" --draft "$here/bundle" --log "$here/guard-log.sqlite3" "$@"
