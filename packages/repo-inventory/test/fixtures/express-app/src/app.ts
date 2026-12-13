import express from "express";
import { requireAuth } from "./middleware/auth";
import { API_PREFIX } from "./constants";
import { createAdminRouter } from "./routes/admin";
import { registerHealth } from "./routes/health";
import reportsRouter from "./routes/reports";
import { uploadsRouter } from "./routes/uploads";
import { usersRouter } from "./routes/users";
import { webhooks } from "./routes/webhooks";

const tenantPrefix = process.env.TENANT_PREFIX ?? "/t";

export const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

registerHealth(app);

app.post("/login", (req, res) => {
  const { email, password } = req.body;
  res.json({ ok: Boolean(email && password) });
});

app.use(`${API_PREFIX}/users`, usersRouter);
app.use(`${API_PREFIX}/uploads`, requireAuth, uploadsRouter);
app.use("/admin", createAdminRouter());
app.use(tenantPrefix, reportsRouter);
app.use("/hooks", webhooks);

for (const verb of ["get", "post"] as const) {
  app[verb]("/dynamic", (_req, res) => {
    res.end();
  });
}

app.get(/^\/legacy\/(\d+)$/, (_req, res) => {
  res.end();
});

app.get("/search", (req, res) => {
  const { q, page } = req.query;
  res.json({ q, page, sort: req.query.sort });
});
