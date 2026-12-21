const { exec } = require('child_process');
const http = require('http');
const express = require('express');
const _ = require('lodash');
const serialize = require('node-serialize');

const router = express.Router();

// Inyeccion de comandos (CWE-78)
router.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, stdout) => {
    res.type('text/plain').send(stdout);
  });
});

// Inyeccion de codigo (CWE-94)
router.get('/calc', (req, res) => {
  const result = eval(req.query.expr);
  res.json({ result });
});

// SSRF (CWE-918)
router.get('/fetch', (req, res) => {
  http
    .get(req.query.url, (upstream) => upstream.pipe(res))
    .on('error', () => res.status(502).send('Error de conexion'));
});

// Deserializacion insegura (CWE-502)
router.post('/import', (req, res) => {
  const data = serialize.unserialize(req.body.data);
  res.json({ keys: Object.keys(data) });
});

// Prototype pollution (CWE-1321)
router.post('/settings', (req, res) => {
  const settings = _.merge({ theme: 'light' }, req.body);
  res.json(settings);
});

// Expresion regular vulnerable a ReDoS (CWE-1333)
router.get('/validate', (req, res) => {
  const valid = /^([a-zA-Z0-9]+)+$/.test(req.query.value);
  res.json({ valid });
});

module.exports = router;
