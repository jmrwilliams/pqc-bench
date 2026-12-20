#!/bin/sh
# Connect `bssl client` to an `assure client --listen` server N times.
#
#   env: HOST PORT CURVES (bssl -curves name) CA (path to ca.pem) N
for i in $(seq 1 "$N"); do
  bssl client -connect "$HOST:$PORT" -curves "$CURVES" -root-certs "$CA" \
      -server-name localhost -min-version tls1.3 </dev/null
  echo "rc=$?"
done
