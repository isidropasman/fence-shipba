import { Router } from "express";
import { z } from "zod";
import { allowAnonymous } from "../middleware/public";
import { requireAuth } from "../middleware/auth";
import * as controller from "./users.controller";

const CreateUser = z.object({ email: z.string().email(), name: z.string(), role: z.enum(["admin", "member"]) });

export const usersRouter = Router();

usersRouter.get("/", requireAuth, controller.list);

usersRouter.post("/", requireAuth, (req, res) => {
  const input = CreateUser.parse(req.body);
  res.status(201).json(input);
});

usersRouter.get("/public-profile/:handle", allowAnonymous, (req, res) => {
  res.json({ handle: req.params.handle });
});

usersRouter
  .route("/:id")
  .get(requireAuth, (req, res) => {
    res.json({ id: req.params.id });
  })
  .delete(requireAuth, (req, res) => {
    res.status(204).end();
  });

usersRouter.patch("/:id", (req, res) => {
  const body = req.body;
  // biome-ignore lint/complexity/useLiteralKeys: the scanner has to read string-literal element access too
  res.json({ name: body.name, avatar: body["avatarUrl"] });
});
