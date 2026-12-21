// CODIGO VULNERABLE A PROPOSITO. No desplegar ni exponer a una red.
const express = require('express');
const minimist = require('minimist');

const users = require('./routes/users');
const files = require('./routes/files');
const tools = require('./routes/tools');

const args = minimist(process.argv.slice(2));
const port = args.port || 3000;

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use('/users', users);
app.use('/files', files);
app.use('/tools', tools);

// Solo escucha en localhost porque la aplicacion es vulnerable.
app.listen(port, '127.0.0.1', () => {
  console.log(`Escuchando en http://127.0.0.1:${port}`);
});
