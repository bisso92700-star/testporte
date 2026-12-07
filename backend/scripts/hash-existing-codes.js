// Migre les codes utilisateurs existants (stockés en clair dans la colonne
// "code") vers leur empreinte HMAC-SHA256 (colonne "code_hash").
//
// Prérequis : avoir exécuté backend/migrations/003_security_hardening.sql
// sur la base cible, et disposer des variables d'environnement
// DATABASE_URL, PGSSL et CODE_HASH_SECRET (les mêmes que celles utilisées
// par le serveur en production — un fichier .env local suffit).
//
// Utilisation :
//   cd backend
//   npm install
//   node scripts/hash-existing-codes.js
//
// Ce script ne supprime rien : il se contente de remplir code_hash pour
// chaque utilisateur qui ne l'a pas encore. Il peut être relancé sans
// risque (il ignore les lignes déjà migrées).

require('dotenv').config();
const pool = require('../db');
const { hashCode } = require('../utils/codeHash');

async function main() {
  if (!process.env.CODE_HASH_SECRET) {
    console.error("CODE_HASH_SECRET manquant dans l'environnement. Abandon.");
    process.exit(1);
  }

  const { rows } = await pool.query(
    "SELECT id, code FROM users WHERE code_hash IS NULL AND code IS NOT NULL"
  );

  console.log(`${rows.length} utilisateur(s) à migrer...`);

  for (const u of rows) {
    const codeHash = hashCode(u.code);
    await pool.query('UPDATE users SET code_hash = $1 WHERE id = $2', [codeHash, u.id]);
    console.log(`  -> utilisateur ${u.id} migré.`);
  }

  console.log('Terminé.');
  await pool.end();
}

main().catch((e) => {
  console.error('Erreur lors de la migration des codes :', e);
  process.exit(1);
});
