#!/bin/bash
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
    -- Crear base de datos de privilegios si no existe
    SELECT 'CREATE DATABASE privilegios'
    WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'privilegios')\gexec

    -- Crear roles estándar de desarrollo si no existen
    DO \$\$
    BEGIN
        IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'usr_capacitacion') THEN
            CREATE ROLE usr_capacitacion WITH LOGIN PASSWORD 'dev_password';
        END IF;
        IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'casaos') THEN
            CREATE ROLE casaos WITH LOGIN PASSWORD 'dev_password';
        END IF;
        IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'usr_privilegios_ro') THEN
            CREATE ROLE usr_privilegios_ro WITH LOGIN PASSWORD 'dev_password';
        END IF;
    END
    \$\$;

    -- Conceder permisos sobre bases de datos
    GRANT ALL PRIVILEGES ON DATABASE hu_rrhh_sgc TO dev_user;
    GRANT ALL PRIVILEGES ON DATABASE hu_rrhh_sgc TO usr_capacitacion;
    GRANT ALL PRIVILEGES ON DATABASE privilegios TO dev_user;
    GRANT ALL PRIVILEGES ON DATABASE privilegios TO casaos;
EOSQL
