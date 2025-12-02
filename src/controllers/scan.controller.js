import scanService from "../services/scan.service.js";
import { HTTP_STATUS } from "../config/constants.js";
import { logger } from "../utils/logger.js";

/**
 * Controller for scan-related endpoints
 */
class ScanController {
  /**
   * Get all scans
   * @route GET /api/scans
   */
  async getAllScans(req, res, next) {
    try {
      logger.info("Fetching all scans");

      const result = await scanService.getAllScans();

      logger.info(`Successfully fetched ${result["scan-count"]} scans`);

      return res.status(HTTP_STATUS.OK).json(result);
    } catch (error) {
      logger.error("Error fetching scans", { error: error.message });
      next(error);
    }
  }

  /**
   * Get a single scan by ID
   * @route GET /api/scans/:id
   */
  async getScanById(req, res, next) {
    try {
      const { id } = req.params;

      logger.info(`Fetching scan with ID: ${id}`);

      const result = await scanService.getScanById(id);

      if (!result) {
        return res.status(HTTP_STATUS.NOT_FOUND).json({
          success: false,
          message: "Scan not found",
        });
      }

      logger.info(`Successfully fetched scan with ID: ${id}`);

      return res.status(HTTP_STATUS.OK).json(result);
    } catch (error) {
      logger.error(`Error fetching scan with ID: ${req.params.id}`, {
        error: error.message,
      });
      next(error);
    }
  }
}

export default new ScanController();
