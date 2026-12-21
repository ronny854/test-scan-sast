const fs = require('fs');
const path = require('path');
const express = require('express');

const router = express.Router();
const PUBLIC_DIR = path.join(__dirname, '..', '..', 'public');

// Path traversal (CWE-22)
router.get('/read', (req, res) => {
  const file = path.join(PUBLIC_DIR, req.query.file);
  fs.readFile(file, 'utf8', (err, data) => {
    if (err) {
      return res.status(404).send('Archivo no encontrado');
    }
    res.type('text/plain').send(data);
  });
});

// Redireccion abierta (CWE-601)
router.get('/redirect', (req, res) => {
  res.redirect(req.query.url);
});

module.exports = router;
