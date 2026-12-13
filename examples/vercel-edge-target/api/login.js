const { endpoint, jsonBody } = require("./_app");
const { testLogin } = require("./_data");

module.exports = endpoint(["POST"], (req, res) => {
  const body = jsonBody(req);
  if (!body.ok) return res.status(body.status).json({ error: body.error });
  const { username, password } = body.value;
  if (username !== testLogin.username || password !== testLogin.password)
    return res.status(401).json({ error: "invalid_credentials" });
  return res.status(200).json({ synthetic: true, session: "synthetic-session", user: username });
});
