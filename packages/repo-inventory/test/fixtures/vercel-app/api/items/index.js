const { endpoint } = require("../_wrap");

module.exports = endpoint(["GET", "POST"], (req, res) => {
  if (req.method !== "POST") return res.status(200).json({ items: [] });
  const { sku, quantity } = req.body;
  return res.status(201).json({ sku, quantity });
});
