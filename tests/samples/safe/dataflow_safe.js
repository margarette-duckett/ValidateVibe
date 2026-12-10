const id = req.query.id;
const sql = "SELECT * FROM users WHERE id = ?";
db.query(sql, [id]);

const fixed = "SELECT 1";
db.query(fixed);

function a() {
    const q = "SELECT * FROM t WHERE x = " + input;
}
function b(q) {
    db.query(q);
}

const details = "Something went wrong";
res.status(500).send(details);

let query = "SELECT * FROM t WHERE x = " + input;
query = "SELECT * FROM t";
db.query(query);