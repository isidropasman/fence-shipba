const { endpoint } = require("../_app");
const { invoices } = require("../_data");

module.exports = endpoint(["GET"], (req, res) => {
  const invoice = invoices.find((i) => i.id === req.query.id);
  if (!invoice) return res.status(404).json({ error: "invoice_not_found" });
  return res.status(200).json({ synthetic: true, invoice });
});
