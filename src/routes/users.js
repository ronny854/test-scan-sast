const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');

const config = require('../config');
const db = require('../db');

const router = express.Router();

// Inyeccion SQL (CWE-89)
router.get('/search', (req, res) => {
  const sql = "SELECT id, name FROM users WHERE name = '" + req.query.name + "'";
  db.query(sql, (err, rows) => {
    if (err) {
      // Exposicion de informacion en errores (CWE-209)
      return res.status(500).send(err.stack);
    }
    res.json(rows);
  });
});

// XSS reflejado (CWE-79)
router.get('/hello', (req, res) => {
  res.send('<h1>Hola ' + req.query.name + '</h1>');
});

router.post('/login', (req, res) => {
  // Hash debil para contrasenas (CWE-327 / CWE-916)
  const hash = crypto.createHash('md5').update(req.body.password).digest('hex');

  db.query(
    'SELECT id FROM users WHERE name = ? AND password = ?',
    [req.body.name, hash],
    (err, rows) => {
      if (err || rows.length === 0) {
        return res.status(401).send('Credenciales invalidas');
      }
      // JWT firmado con un secreto embebido en el codigo (CWE-798)
      const token = jwt.sign({ id: rows[0].id }, config.jwtSecret);
      // Cookie sin httpOnly ni secure (CWE-614 / CWE-1004)
      res.cookie('session', token, { httpOnly: false, secure: false });
      res.send('OK');
    }
  );
});

// Token generado con un generador no criptografico (CWE-338)
router.post('/reset-password', (req, res) => {
  const resetToken = Math.random().toString(36).slice(2);
  res.json({ resetToken });
});

module.exports = router;
