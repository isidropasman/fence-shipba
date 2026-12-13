import express from "express";
const app = express();
app.get("/users/:id", (req, res) => res.json({ id: req.params.id }));
app.listen(Number(process.env.PORT ?? 3000));
