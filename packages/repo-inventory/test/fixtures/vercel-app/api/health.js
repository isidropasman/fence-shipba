const { endpoint } = require("./_wrap");

module.exports = endpoint(["GET"], (_req, res) => res.status(200).json({ ok: true }));
