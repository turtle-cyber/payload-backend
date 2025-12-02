import express from "express";
import scanController from "../controllers/scan.controller.js";

const router = express.Router();

/**
 * @route   GET /api/scans
 * @desc    Get all scans
 * @access  Public
 */
router.get("/", scanController.getAllScans.bind(scanController));

/**
 * @route   GET /api/scans/:id
 * @desc    Get a single scan by ID
 * @access  Public
 */
router.get("/:id", scanController.getScanById.bind(scanController));

export default router;
