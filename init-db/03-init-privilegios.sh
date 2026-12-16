#!/bin/bash
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "privilegios" -f /docker-entrypoint-initdb.d/privilegios-schema.sql
