const { endpoint, jsonBody } = require("./_app");
const { invoices } = require("./_data");

module.exports = endpoint(["GET", "POST"], (req, res) => {
  if (req.method !== "POST") return res.status(200).json({ synthetic: true, invoices });
  const body = jsonBody(req);
  if (!body.ok) return res.status(body.status).json({ error: body.error });
  const { customer, total } = body.value;
  if (typeof customer !== "string" || !customer || typeof total !== "number" || !Number.isFinite(total) || total <= 0)
    return res.status(422).json({ error: "invalid_invoice" });
  // Nothing is stored: the target is stateless, the created invoice only exists in this response.
  return res.status(201).json({ synthetic: true, invoice: { id: "inv_synthetic", customer, total, currency: "USD", status: "open" } });
});
