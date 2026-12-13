module.exports = (_req, res) => res.status(200).json({ synthetic: true, invoices: [{ id: "inv_demo_1", total: 100 }] });
