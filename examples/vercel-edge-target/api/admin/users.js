const { endpoint } = require("../_app");
const { users, testAdminHeader } = require("../_data");

module.exports = endpoint(["GET"], (req, res) => {
  if (req.headers[testAdminHeader] !== "1") return res.status(403).json({ error: "forbidden" });
  return res.status(200).json({ synthetic: true, users });
});
