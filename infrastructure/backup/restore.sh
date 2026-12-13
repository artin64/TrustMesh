#!/bin/sh
# Restore a backup directory produced by backup.sh into an EMPTY database and storage volume.
# Usage (inside a container with PG* env vars and /data mounted):  restore.sh /backups/<stamp>
# Always rehearse a restore on a scratch environment, then run `python -m app.cli verify-chains`.
set -eu
SRC="${1:?usage: restore.sh /backups/<stamp>}"
(cd "$SRC" && sha256sum -c SHA256SUMS)
pg_restore --clean --if-exists --no-owner --dbname="$PGDATABASE" "$SRC/database.dump"
tar -C /data -xzf "$SRC/evidence-storage.tar.gz"
echo "restored from $SRC - now run: python -m app.cli verify-chains"
