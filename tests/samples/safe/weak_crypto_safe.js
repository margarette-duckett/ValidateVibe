const x = Math.random() * canvas.width;
const pick = items[Math.floor(Math.random() * items.length)];
const token = crypto.randomBytes(32).toString("hex");
const id = crypto.randomUUID();
const hash = crypto.createHash("sha256").update(data).digest("hex");
const agent = new https.Agent({ rejectUnauthorized: true });
// const old = crypto.createHash("md5");
// rejectUnauthorized: false