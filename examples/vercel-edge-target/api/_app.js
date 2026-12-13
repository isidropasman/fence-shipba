// Every answer produced by application code carries x-reached-app, so a caller can tell a refusal by the
// app (401/403/405 with the header) from one by the edge firewall (no header).
const endpoint = (methods, handler) => (req, res) => {
  res.setHeader("x-reached-app", "1");
  res.setHeader("cache-control", "no-store");
  const allowed = methods.includes("GET") ? [...methods, "HEAD"] : methods;
  if (!allowed.includes(req.method)) {
    res.setHeader("allow", allowed.join(", "));
    return res.status(405).json({ error: "method_not_allowed" });
  }
  return handler(req, res);
};

const jsonBody = (req) => {
  const type = String(req.headers["content-type"] ?? "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  if (type !== "application/json") return { ok: false, status: 415, error: "unsupported_media_type" };
  let body;
  try {
    // Vercel parses the body lazily and throws from the getter on malformed JSON.
    body = req.body;
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  }
  if (typeof body !== "object" || body === null || Array.isArray(body))
    return { ok: false, status: 400, error: "invalid_json" };
  return { ok: true, value: body };
};

module.exports = { endpoint, jsonBody };
