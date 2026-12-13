const { Router } = require("express");

const router = Router();

// biome-ignore lint/complexity/useArrowFunction: the scanner has to read function expressions too
router.get("/", function (req, res) {
  res.json([]);
});

// biome-ignore lint/complexity/useArrowFunction: the scanner has to read function expressions too
router.post("/", function (req, res) {
  const { sku, quantity } = req.body;
  res.status(201).json({ sku, quantity });
});

module.exports = router;
