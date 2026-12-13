const { endpoint } = require("./_app");
const { products } = require("./_data");

module.exports = endpoint(["GET"], (_req, res) => res.status(200).json({ synthetic: true, products }));
