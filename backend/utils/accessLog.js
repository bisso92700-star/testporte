// Journalise une tentative de connexion (utilisateur ou admin), avec
// l'adresse IP quand elle est disponible. Indépendant du logAccess()
// historique de routes/public.js (qui journalise les actions sur la porte),
// pour ne pas risquer de modifier son comportement existant.
async function logLoginAttempt(pool, { userId = null, userName, action, status, ip = null }) {
  await pool.query(
    'INSERT INTO access_logs (user_id, user_name, action, status, ip_address) VALUES ($1,$2,$3,$4,$5)',
    [userId, userName, action, status, ip]
  );
}

module.exports = { logLoginAttempt };
