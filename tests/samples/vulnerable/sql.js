const id = req.query.id;

db.query("SELECT * FROM users WHERE id = " + id);
connection.execute('SELECT * FROM orders WHERE user = ' + userId);
db.query(`SELECT * FROM users WHERE name = '${name}'`);
pool.query("UPDATE users SET email = '" + email + "' WHERE id = " + id);
knex.raw(`SELECT * FROM ${table}`);