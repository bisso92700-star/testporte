require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');

const pool = require('./db');
const publicRoutes = require('./routes/public');
const adminRoutes = require('./routes/admin');

const app = express();

app.set('trust proxy', 1); // Render est derriÃ¨re un proxy inverse

app.use(helmet());
app.use(express.json());
app.use(
  cors({
    origin: process.env.FRONTEND_ORIGIN,
  })
);

app.get('/health', (req, res) => res.json({ ok: true }));

app.use('/api', publicRoutes);
app.use('/api/admin', adminRoutes);

// Gestionnaire d'erreurs gÃ©nÃ©rique (ne jamais renvoyer la stack au client)
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Erreur serveur.' });
});

// CrÃ©e le compte administrateur au tout premier dÃ©marrage, Ã  partir de
// ADMIN_INITIAL_PIN. Les dÃ©marrages suivants ne font rien (la ligne existe dÃ©jÃ ).
async function ensureAdminSeed() {
  const { rows } = await pool.query('SELECT id FROM admins WHERE id = 1');
  if (rows.length) return;

  const initialPin = process.env.ADMIN_INITIAL_PIN;
  if (!initialPin) {
    console.error(
      "ADMIN_INITIAL_PIN manquant : impossible de crÃ©er le compte administrateur au premier dÃ©marrage."
    );
    return;
  }

  const hash = await bcrypt.hash(initialPin, 12);
  await pool.query('INSERT INTO admins (id, pin_hash) VALUES (1, $1)', [hash]);
  console.log(
    "Compte administrateur initialisÃ© avec succÃ¨s. Vous pouvez retirer ADMIN_INITIAL_PIN des variables d'environnement."
  );
}

const PORT = process.env.PORT || 3000;

ensureAdminSeed()
  .catch((e) => console.error('Erreur lors de l\'initialisation du compte admin :', e))
  .finally(() => {
    app.listen(PORT, () => console.log(`API Big Trap en Ã©coute sur le port ${PORT}`));
  });
