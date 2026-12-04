const sessionToken = Math.random().toString(36).slice(2);
const csrfValue = "id-" + Math.random();
const hash = crypto.createHash("md5").update(password).digest("hex");
const digest = crypto.createHash('sha1').update(data).digest('hex');
const legacy = CryptoJS.MD5(password).toString();
const agent = new https.Agent({ rejectUnauthorized: false });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
