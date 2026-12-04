try { risky(); } catch (e) { logger.error(e); }
try {
    risky();
} catch (err) {
    console.error(err.stack);
    throw err;
}
fetch(url).catch((err) => handle(err));
loadData().catch(function (err) { report(err); });
app.get("/a", (req, res) => {
    try { run(); } catch (err) {
        logger.error(err.stack);
        res.status(500).send("Something went wrong");
    }
});
app.get("/b", (req, res) => {
    res.status(500).json({ error: "Internal error" });
});
// try { risky(); } catch (e) {}