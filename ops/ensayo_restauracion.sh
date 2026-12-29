#!/usr/bin/env bash
# Respalda hu_rrhh_sgc y comprueba que se puede restaurar, en un PostgreSQL desechable y sin red.
# En el contenedor de origen solo se ejecutan lecturas (pg_dump, pg_dumpall, SELECT count).
#
#   Ensayo en dev:   ./ops/ensayo_restauracion.sh
#   Producción:      ORIGEN=postgresql USUARIO=casaos ./ops/ensayo_restauracion.sh
#
# Variables: ORIGEN, USUARIO (superusuario del origen), BD, DESTINO (carpeta de respaldos), IMAGEN.
set -euo pipefail
umask 077

ORIGEN="${ORIGEN:-sgch-db-dev}"
USUARIO="${USUARIO:-}"
BD="${BD:-hu_rrhh_sgc}"
DESTINO="${DESTINO:-$HOME/respaldos-sgch}"
IMAGEN="${IMAGEN:-postgres:17-alpine}"

SELLO="$(date +%Y%m%d-%H%M%S)"
DIR="$DESTINO/$BD-$SELLO"
TMP="sgch-ensayo-restauracion-$SELLO"
mkdir -p "$DIR"

CONTEOS="SELECT format('%I.%I', schemaname, tablename),
  (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I.%I', schemaname, tablename), false, true, '')))[1]::text
FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') ORDER BY 1"

en_origen() { # $1 = orden; usa USUARIO o, si está vacío, el POSTGRES_USER del contenedor
  docker exec -i -e U="$USUARIO" -e BD="$BD" -e Q="$CONTEOS" "$ORIGEN" sh -c 'U="${U:-$POSTGRES_USER}"; '"$1"
}
contar_origen() { en_origen 'psql -U "$U" -d "$BD" -X -At -v ON_ERROR_STOP=1 -c "$Q"'; }

limpiar() { docker rm -f "$TMP" >/dev/null 2>&1 || true; } # solo el contenedor creado por este script
trap limpiar EXIT

echo "1/5 Conteos en el origen ($ORIGEN)"
contar_origen > "$DIR/conteos_antes.txt"

echo "2/5 Respaldo en $DIR"
en_origen 'pg_dump -U "$U" -d "$BD" -Fc' > "$DIR/$BD.dump"
en_origen 'pg_dumpall -U "$U" --globals-only --no-role-passwords' > "$DIR/roles.sql"
contar_origen > "$DIR/conteos_despues.txt"
(cd "$DIR" && sha256sum "$BD.dump" roles.sql > SHA256SUMS)

echo "3/5 PostgreSQL desechable ($IMAGEN, sin red, datos en memoria)"
docker run -d --name "$TMP" --network none --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=restore_admin -e POSTGRES_HOST_AUTH_METHOD=trust "$IMAGEN" >/dev/null
for i in $(seq 60); do
  docker exec "$TMP" pg_isready -q -h 127.0.0.1 -U restore_admin && break
  [ "$i" = 60 ] && { echo "El PostgreSQL temporal no arrancó" >&2; exit 1; }
  sleep 1
done

echo "4/5 Restauración"
docker exec -i "$TMP" psql -U restore_admin -d postgres -X -q < "$DIR/roles.sql" > "$DIR/roles.log" 2>&1
docker exec "$TMP" createdb -U restore_admin "$BD"
docker exec -i "$TMP" pg_restore -U restore_admin -d "$BD" --exit-on-error < "$DIR/$BD.dump"
docker exec "$TMP" psql -U restore_admin -d "$BD" -X -At -v ON_ERROR_STOP=1 -c "$CONTEOS" > "$DIR/conteos_restaurado.txt"

echo "5/5 Verificación"
if ! diff -q "$DIR/conteos_antes.txt" "$DIR/conteos_despues.txt" >/dev/null; then
  echo "AVISO: el origen cambió durante el respaldo. Repetir sin usuarios conectados." >&2
  exit 2
fi
if ! diff "$DIR/conteos_antes.txt" "$DIR/conteos_restaurado.txt"; then
  echo "FALLO: los conteos restaurados no coinciden (arriba la diferencia)." >&2
  exit 1
fi
echo "OK: $(wc -l < "$DIR/conteos_restaurado.txt") tablas con los mismos conteos. Respaldo conservado en $DIR"
