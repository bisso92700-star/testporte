const express = require('express');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const pool = require('../db');
const { sign, requireAdmin, cookieOptions } = require('../middleware/auth');

const router = express.Router();

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 8,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de tentatives. Réessayez plus tard.' },
});

router.post('/login', adminLoginLimiter, async (req, res) => {
  const pin = String(req.body.pin || '');
  const { rows } = await pool.query('SELECT pin_hash FROM admins WHERE id = 1');
  const admin = rows[0];
  if (!admin) {
    return res.status(500).json({ error: "Compte administrateur non initialisé (vérifiez ADMIN_INITIAL_PIN au démarrage)." });
  }

  const ok = await bcrypt.compare(pin, admin.pin_hash);
  if (!ok) return res.status(401).json({ error: 'Code PIN administrateur incorrect.' });

  const token = sign({ role: 'admin' }, '2h');
  res.cookie('admin_token', token, cookieOptions(2 * 60 * 60 * 1000));
  res.json({ ok: true });
});

router.post('/logout', (req, res) => {
  res.clearCookie('admin_token', { path: '/' });
  res.json({ ok: true });
});

// Tout ce qui suit nécessite une session admin valide
router.use(requireAdmin);

router.put('/pin', async (req, res) => {
  const currentPin = String(req.body.currentPin || '');
  const newPin = String(req.body.newPin || '');
  if (newPin.length < 4) {
    return res.status(400).json({ error: 'Le nouveau PIN doit faire au moins 4 caractères.' });
  }

  const { rows } = await pool.query('SELECT pin_hash FROM admins WHERE id = 1');
  const ok = await bcrypt.compare(currentPin, rows[0].pin_hash);
  if (!ok) return res.status(401).json({ error: 'PIN actuel incorrect.' });

  const newHash = await bcrypt.hash(newPin, 12);
  await pool.query('UPDATE admins SET pin_hash = $1, updated_at = now() WHERE id = 1', [newHash]);
  res.json({ ok: true });
});

// --- Utilisateurs ---
router.get('/users', async (req, res) => {
  const { rows } = await pool.query('SELECT id, name, code, status, created_at FROM users ORDER BY created_at DESC');
  res.json({ users: rows });
});

router.post('/users', async (req, res) => {
  const name = String(req.body.name || '').trim();
  const code = String(req.body.code || '').trim();
  const status = req.body.status === 'SUSPENDED' ? 'SUSPENDED' : 'ACTIVE';
  if (!name || !code) return res.status(400).json({ error: 'Nom et code requis.' });

  try {
    const { rows } = await pool.query(
      'INSERT INTO users (name, code, status) VALUES ($1,$2,$3) RETURNING id, name, code, status, created_at',
      [name, code, status]
    );
    res.status(201).json({ user: rows[0] });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Cet identifiant est déjà attribué.' });
    throw e;
  }
});

router.patch('/users/:id', async (req, res) => {
  const { status } = req.body;
  if (!['ACTIVE', 'SUSPENDED'].includes(status)) {
    return res.status(400).json({ error: 'Statut invalide.' });
  }
  const { rows } = await pool.query(
    'UPDATE users SET status = $1, updated_at = now() WHERE id = $2 RETURNING id, name, code, status',
    [status, req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'Utilisateur introuvable.' });
  res.json({ user: rows[0] });
});

router.delete('/users/:id', async (req, res) => {
  await pool.query('DELETE FROM users WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
});

// --- Configuration du récepteur ---
// Le numéro n'est jamais renvoyé ici : seulement s'il est configuré ou non.
router.get('/receiver-config', async (req, res) => {
  const { rows } = await pool.query(
    "SELECT (sim_number IS NOT NULL AND sim_number <> '') AS sim_configured, close_cmd_preset, close_cmd, status_cmd, allow_status FROM receiver_config WHERE id = 1"
  );
  res.json({ config: rows[0] });
});

// Révélation ponctuelle du numéro, protégée par une ré-authentification PIN.
router.post('/receiver-config/reveal', async (req, res) => {
  const pin = String(req.body.currentPin || '');
  const { rows: arows } = await pool.query('SELECT pin_hash FROM admins WHERE id = 1');
  const ok = await bcrypt.compare(pin, arows[0].pin_hash);
  if (!ok) return res.status(401).json({ error: 'PIN incorrect.' });

  const { rows } = await pool.query('SELECT sim_number FROM receiver_config WHERE id = 1');
  res.json({ simNumber: rows[0]?.sim_number || '' });
});

router.put('/receiver-config', async (req, res) => {
  const { simNumber, closeCmdPreset, closeCmd, statusCmd, allowStatus } = req.body;
  if (!closeCmd) return res.status(400).json({ error: 'La trame de fermeture est requise.' });

  if (simNumber) {
    await pool.query(
      `UPDATE receiver_config
       SET sim_number = $1, close_cmd_preset = $2, close_cmd = $3, status_cmd = $4, allow_status = $5, updated_at = now()
       WHERE id = 1`,
      [simNumber, closeCmdPreset || null, closeCmd, statusCmd || '#PWD1234#STATUS?', Boolean(allowStatus)]
    );
  } else {
    // Champ laissé vide : on ne touche pas au numéro déjà enregistré.
    await pool.query(
      `UPDATE receiver_config
       SET close_cmd_preset = $1, close_cmd = $2, status_cmd = $3, allow_status = $4, updated_at = now()
       WHERE id = 1`,
      [closeCmdPreset || null, closeCmd, statusCmd || '#PWD1234#STATUS?', Boolean(allowStatus)]
    );
  }
  res.json({ ok: true });
});

// --- Journal d'accès ---
router.get('/logs', async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, user_name, user_code, action, status, created_at FROM access_logs ORDER BY created_at DESC LIMIT 200'
  );
  res.json({ logs: rows });
});

router.delete('/logs', async (req, res) => {
  await pool.query('DELETE FROM access_logs');
  res.json({ ok: true });
});

module.exports = router;
