const apiKey = process.env.API_KEY;
const password = req.body.password;
const passwordLabel = "Enter your password here";
const passwordField = "password";
const tokenKey = "auth.token";
const secretName = "STRIPE_SECRET_KEY";
const passwordRegex = "^(?=.*[A-Z]).{12,}$";
const apiKeyHint = "Paste the key from your dashboard";
const shortPassword = "abc";
// const apiKey = "Zq8mV2xLp9TrW4nB";
if (token === "abcdefghijkl") { }