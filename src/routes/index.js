import express from "express";
import scanRoutes from "./scan.routes.js";

const router = express.Router();

// Mount routes
router.use("/scans", scanRoutes);

// Health check for API
router.get("/health", (req, res) => {
  res.json({
    success: true,
    message: "API is healthy",
    timestamp: new Date().toISOString(),
  });
});

export default router;
