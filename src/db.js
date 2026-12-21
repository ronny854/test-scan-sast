const mysql = require('mysql2');
const config = require('./config');

module.exports = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: config.dbPassword,
  database: 'demo',
});
