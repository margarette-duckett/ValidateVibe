const id = req.query.id;

db.query("SELECT * FROM users WHERE id = ?", [id]);
db.query("SELECT * FROM users WHERE id = $1", [id]);
connection.execute("SELECT * FROM orders WHERE user = ?", [userId]);
db.query(`SELECT * FROM users`);
db.query(sql, [id]);
const label = "Select " + name;
document.querySelector("select#" + id);
// db.query("SELECT * FROM users WHERE id = " + id);