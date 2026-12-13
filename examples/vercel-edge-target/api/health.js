const { endpoint } = require("./_app");

module.exports = endpoint(["GET"], (_req, res) => res.status(200).json({ ok: true, service: "fence-edge-target" }));
