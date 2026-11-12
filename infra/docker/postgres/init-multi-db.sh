#!/usr/bin/env bash
# ==============================================================================
# infra/docker/postgres/init-multi-db.sh
# Inicialização automatizada de múltiplos bancos de dados no Postgres 16
# Bancos criados: n8n_db, ops_db, taskosaur_db
# ==============================================================================

set -euo pipefail

function create_user_and_database() {
    local database=$1
    echo "Creating database '$database' if not exists..."
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
        SELECT 'CREATE DATABASE $database'
        WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '$database')\gexec
        GRANT ALL PRIVILEGES ON DATABASE $database TO $POSTGRES_USER;
EOSQL
}

if [ -n "${POSTGRES_MULTIPLE_DATABASES:-}" ]; then
    echo "Multiple database creation requested: $POSTGRES_MULTIPLE_DATABASES"
    for db in $(echo "$POSTGRES_MULTIPLE_DATABASES" | tr ',' ' '); do
        create_user_and_database "$db"
    done
    echo "Multiple databases created successfully!"
else
    # Default set of databases for Agentic OS core mesh
    DEFAULT_DATABASES="n8n_db,ops_db,taskosaur_db"
    echo "Creating default Agentic OS databases: $DEFAULT_DATABASES"
    for db in $(echo "$DEFAULT_DATABASES" | tr ',' ' '); do
        create_user_and_database "$db"
    done
    echo "Default databases created successfully!"
fi
