import express from "express";
import multer from "multer";

const upload = multer({ limits: { fileSize: 1024 * 1024 } });

export const uploadsRouter = express.Router();

uploadsRouter.post("/avatar", upload.single("avatar"), (req, res) => {
  res.json({ size: req.file?.size ?? 0 });
});

uploadsRouter.post("/document", upload.single("file"), (req, res) => {
  res.json({ title: req.body.title });
});
