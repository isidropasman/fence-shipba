const endpoint = (methods, handler) => (req, res) => {
  if (!methods.includes(req.method)) return res.status(405).end();
  return handler(req, res);
};

module.exports = { endpoint };
