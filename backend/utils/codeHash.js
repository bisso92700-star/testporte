// Les codes utilisateurs (ex: "MARC24-7Qk9") sont des secrets à forte entropie
// choisis/attribués par l'administrateur, pas des mots de passe humains
// faibles. Un hachage rapide et à clé (HMAC-SHA256) est donc le bon choix
// ici : contrairement à bcrypt, il permet une recherche directe en base par
// égalité exacte (index unique, O(1)) tout en empêchant qu'un dump de la
// base de données révèle les codes en clair. La clé secrète (pepper) ne vit
// que dans la variable d'environnement CODE_HASH_SECRET, jamais en base :
// sans elle, un attaquant qui vole la base ne peut pas vérifier une
// hypothèse de code, même par force brute.
const crypto = require('crypto');

function hashCode(code) {
  const secret = process.env.CODE_HASH_SECRET;
  if (!secret) {
    throw new Error("CODE_HASH_SECRET manquant dans les variables d'environnement.");
  }
  // Normalisation : insensible à la casse et aux espaces, comme l'ancien
  // comportement (LOWER(code)) avant le hachage.
  const normalized = String(code).trim().toLowerCase();
  return crypto.createHmac('sha256', secret).update(normalized).digest('hex');
}

module.exports = { hashCode };
