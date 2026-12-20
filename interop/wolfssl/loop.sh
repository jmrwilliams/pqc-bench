#!/bin/sh
# Connect the wolfSSL example client to an `assure client --listen` server
# N times.  A refused TCP connect is retried (up to 20 in a row) instead of
# counting as an attempt, so a brief hiccup in Docker's port forwarding
# doesn't use up the loop.  Stops after 20 refusals in a row, which is what
# happens once the sweep finishes and the listener closes.
#
#   env: HOST PORT PQC (wolfSSL --pqc name) CA (path to ca.pem) N
cd /wolfssl
i=0; r=0
while [ "$i" -lt "$N" ] && [ "$r" -lt 20 ]; do
  out=$(client -v 4 -x -h "$HOST" -p "$PORT" --pqc "$PQC" -A "$CA" 2>&1); rc=$?
  if echo "$out" | grep -q 'tcp connect failed'; then
    r=$((r+1)); sleep 0.5; continue
  fi
  r=0; i=$((i+1))
  echo "$out"; echo "rc=$rc"
done
