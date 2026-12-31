-- ============================================================
-- Big Trap - Schéma de base de données PostgreSQL (cible, multi-récepteurs)
-- Pour une base déjà en place avec l'ancien schéma (un seul récepteur),
-- utilisez plutôt backend/migrations/002_multi_receivers.sql
-- ============================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto; -- nécessaire pour gen_random_uuid()

-- Compte administrateur unique (PIN stocké hashé, jamais en clair)
CREATE TABLE IF NOT EXISTS admins (
    id            SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    pin_hash      TEXT NOT NULL,
    -- Incrémenté à chaque changement de PIN : invalide immédiatement tous
    -- les jetons de session émis avant ce changement (voir middleware/auth.js).
    token_version INTEGER NOT NULL DEFAULT 1,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Un récepteur = un module GSM physique, avec son propre numéro
CREATE TABLE IF NOT EXISTS receivers (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL UNIQUE,
    sim_number   TEXT NOT NULL,
    status_cmd   TEXT NOT NULL DEFAULT '#PWD1234#STATUS?',
    allow_status BOOLEAN NOT NULL DEFAULT false,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Trames possibles pour fermer la porte d'un récepteur donné.
-- Une seule trame par récepteur peut être "active" (celle réellement envoyée).
CREATE TABLE IF NOT EXISTS receiver_frames (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    receiver_id UUID NOT NULL REFERENCES receivers(id) ON DELETE CASCADE,
    label       TEXT NOT NULL,
    command     TEXT NOT NULL,
    is_active   BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_receiver_frames_one_active
    ON receiver_frames (receiver_id) WHERE is_active;

-- Utilisateurs autorisés à commander une ou plusieurs portes.
-- Le code d'accès n'est jamais stocké en clair : seule son empreinte
-- HMAC-SHA256 (clé = variable d'environnement CODE_HASH_SECRET, voir
-- backend/utils/codeHash.js) est conservée, avec un index unique pour une
-- recherche directe à la connexion.
CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name          TEXT NOT NULL,
    code_hash     TEXT NOT NULL UNIQUE,
    status        TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    -- Incrémenté à chaque changement de statut ou de code : invalide
    -- immédiatement toute session déjà ouverte pour cet utilisateur.
    token_version INTEGER NOT NULL DEFAULT 1,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Association many-to-many : quel utilisateur a accès à quel récepteur
CREATE TABLE IF NOT EXISTS user_receivers (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    receiver_id UUID NOT NULL REFERENCES receivers(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, receiver_id)
);

-- Journal d'accès (traçabilité nominative des commandes envoyées, par récepteur).
-- user_code n'est volontairement jamais rempli (le code n'est jamais écrit
-- en clair nulle part) ; la colonne n'existe que pour compatibilité.
CREATE TABLE IF NOT EXISTS access_logs (
    id            BIGSERIAL PRIMARY KEY,
    user_id       UUID REFERENCES users(id) ON DELETE SET NULL,
    user_name     TEXT NOT NULL,
    user_code     TEXT,
    receiver_id   UUID REFERENCES receivers(id) ON DELETE SET NULL,
    receiver_name TEXT,
    action        TEXT NOT NULL,
    status        TEXT NOT NULL,
    ip_address    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_access_logs_created_at ON access_logs (created_at DESC);

-- Messages de communication affichés en bandeau défilant sur la page publique.
CREATE TABLE IF NOT EXISTS comm_messages (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message                 TEXT NOT NULL CHECK (char_length(message) <= 500),
    starts_at               TIMESTAMPTZ NOT NULL,
    ends_at                 TIMESTAMPTZ NOT NULL,
    -- true  : affiché à tout le monde (même sans connexion) pendant la validité
    -- false : affiché uniquement aux utilisateurs sélectionnés, et seulement
    --         s'ils sont connectés
    visible_when_logged_out BOOLEAN NOT NULL DEFAULT false,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS idx_comm_messages_validity ON comm_messages (starts_at, ends_at);

CREATE TABLE IF NOT EXISTS comm_message_users (
    message_id UUID NOT NULL REFERENCES comm_messages(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (message_id, user_id)
);

-- Un pack = caméra + routeur + relais Wi-Fi 4 canaux, vendu/installé comme un
-- ensemble. stream_url et control_url sont optionnels et renseignés une fois
-- l'installation caméra câblée côté réseau local de l'utilisateur (NAS, box
-- domestique...) ; tant qu'ils sont vides, le pack reste utilisable comme
-- simple fiche (nom + commentaire) sans fonctionnalité caméra active.
CREATE TABLE IF NOT EXISTS packs (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    comment     TEXT,
    -- URL d'une image (snapshot JPEG) rafraîchie périodiquement côté
    -- interface pour simuler un flux "live" sans transcodage serveur.
    stream_url  TEXT,
    -- Point de contrôle local (ex: petit relais tournant sur le NAS) auquel
    -- le backend transmet les ordres de direction de la caméra. Jamais
    -- exposé au navigateur : seul le backend l'appelle.
    control_url TEXT,
    -- Identifiants caméra : remplis ici, le relais déployé sur le NAS les
    -- récupère tout seul (GET /api/relay/cameras) et calcule lui-même
    -- stream_url/control_url ci-dessus. Plus besoin de toucher au NAS pour
    -- ajouter un pack : tout se fait depuis l'admin.
    camera_ip   TEXT,
    cam_user    TEXT,
    cam_pass    TEXT,
    rtsp_path   TEXT NOT NULL DEFAULT 'stream2',
    -- Protocole de contrôle pan/tilt : 'tapo' (pytapo, port 443 fixe) ou
    -- 'onvif' (caméras génériques type Foscam - onvif_port requis alors).
    camera_type TEXT NOT NULL DEFAULT 'tapo',
    onvif_port  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Association many-to-many : quel utilisateur a accès à quel pack
CREATE TABLE IF NOT EXISTS user_packs (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pack_id UUID NOT NULL REFERENCES packs(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, pack_id)
);
