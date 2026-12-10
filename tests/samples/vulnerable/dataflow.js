const id = req.query.id;
const sql = "SELECT * FROM users WHERE id = " + id;
db.query(sql);

const q2 = `SELECT * FROM users WHERE name = '${name}'`;
const q3 = q2;
db.query(q3);

app.get("/x", (req, res) => {
    try { run(); } catch (error) {
        const details = error.stack;
        const message = details;
        res.status(500).send(message);
    }
});