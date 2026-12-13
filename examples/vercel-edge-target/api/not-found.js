const { endpoint } = require("./_app");

const ANY = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

module.exports = endpoint(ANY, (_req, res) => res.status(404).json({ error: "not_found" }));
