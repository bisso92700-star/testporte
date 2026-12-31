-- Ajoute la gestion des "packs" (caméra + routeur + relais Wi-Fi 4 canaux)
-- et leur affectation aux utilisateurs, sur le même principe que les
-- récepteurs. À exécuter sur la base existante avant de déployer le
-- backend mis à jour.

CREATE TABLE IF NOT EXISTS packs (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    comment     TEXT,
    stream_url  TEXT,
    control_url TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_packs (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pack_id UUID NOT NULL REFERENCES packs(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, pack_id)
);
