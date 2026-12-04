try { risky(); } catch (e) { }
try {
    risky();
} catch (err) {
    // ignore
}
try { risky(); } catch { }
fetch(url).catch(() => { });
loadData().catch(function () { });
app.get("/a", (req, res) => {
    try { run(); } catch (err) { res.status(500).send(err.stack); }
});
app.get("/b", (req, res) => {
    try { run(); } catch (err) { res.json({ error: err.stack }); }
});
app.get("/c", (req, res) => {
    try { run(); } catch (error) { res.status(500).send(error); }
});