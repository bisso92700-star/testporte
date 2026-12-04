-- ============================================================
-- Big Trap - Schéma de base de données PostgreSQL
-- À exécuter une fois sur votre base (Supabase : SQL editor,
-- ou via psql) avant le premier démarrage du backend.
-- ============================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto; -- nécessaire pour gen_random_uuid()

-- Compte administrateur unique (PIN stocké hashé, jamais en clair)
CREATE TABLE IF NOT EXISTS admins (
    id         SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    pin_hash   TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Remarque : la ligne admins(id=1) est créée automatiquement par le backend
-- au tout premier démarrage, à partir de la variable d'environnement
-- ADMIN_INITIAL_PIN. Ne pas l'insérer ici.

-- Configuration du module récepteur (une seule ligne)
CREATE TABLE IF NOT EXISTS receiver_config (
    id               SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    sim_number       TEXT,                           -- numéro du module GSM (sensible)
    close_cmd_preset TEXT DEFAULT '#PWD1234#OUT1=OFF',
    close_cmd        TEXT NOT NULL DEFAULT '#PWD1234#OUT1=OFF',
    status_cmd       TEXT NOT NULL DEFAULT '#PWD1234#STATUS?',
    allow_status     BOOLEAN NOT NULL DEFAULT false,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO receiver_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- Utilisateurs autorisés à commander la porte
CREATE TABLE IF NOT EXISTS users (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    code       TEXT NOT NULL UNIQUE,                 -- identifiant/code d'accès personnel
    status     TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_users_code_lower ON users (LOWER(code));

-- Journal d'accès (traçabilité nominative des commandes envoyées)
CREATE TABLE IF NOT EXISTS access_logs (
    id         BIGSERIAL PRIMARY KEY,
    user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    user_name  TEXT NOT NULL,
    user_code  TEXT NOT NULL,
    action     TEXT NOT NULL,
    status     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_access_logs_created_at ON access_logs (created_at DESC);
