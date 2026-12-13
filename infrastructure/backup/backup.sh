#!/bin/sh
# Daily backup: PostgreSQL custom-format dump + tarball of the private evidence store + SHA-256 manifest.
# Encrypt the output directory at rest (disk/volume encryption or `age`/GPG) and copy it OFF the host.
set -eu
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
DEST="/backups/$STAMP"
mkdir -p "$DEST"
pg_dump --format=custom --file="$DEST/database.dump"
tar -C /data -czf "$DEST/evidence-storage.tar.gz" storage
(cd "$DEST" && sha256sum database.dump evidence-storage.tar.gz > SHA256SUMS)
echo "$(date -u +%FT%TZ) backup written to $DEST"
find /backups -mindepth 1 -maxdepth 1 -type d -mtime +"${BACKUP_RETENTION_DAYS:-30}" -exec rm -rf {} +
