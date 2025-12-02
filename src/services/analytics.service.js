import { getDb } from "../utils/mongo-connector.js";
import { DB_CONFIG } from "../config/database.js";

/**
 * Service layer for analytics and data aggregations
 */
class AnalyticsService {
  /**
   * Get severity classification based on confidence score
   * @param {number} confidence - Confidence score (0-1)
   * @returns {string} Severity level
   */
  getSeverityLevel(confidence) {
    if (confidence >= 0.8) return "HIGH";
    if (confidence >= 0.5) return "MEDIUM";
    return "LOW";
  }

  /**
   * Get repos grouped by severity level
   * @returns {Promise<Object>} Repos by severity data
   */
  async getReposBySeverity() {
    const db = getDb();
    const findingsCollection = db.collection(DB_CONFIG.COLLECTIONS.FINDINGS);

    // Aggregate findings by scan_id and calculate average confidence
    const results = await findingsCollection
      .aggregate([
        {
          $group: {
            _id: "$scan_id",
            avgConfidence: { $avg: "$details.confidence" },
            totalFindings: { $sum: 1 },
          },
        },
        {
          $bucket: {
            groupBy: "$avgConfidence",
            boundaries: [0, 0.5, 0.8, 1],
            default: "unknown",
            output: {
              count: { $sum: 1 },
            },
          },
        },
      ])
      .toArray();

    // Transform results into severity labels
    const severityMap = {
      0: "low",
      0.5: "medium",
      0.8: "high",
    };

    const data = {
      high: 0,
      medium: 0,
      low: 0,
    };

    results.forEach((result) => {
      const severityKey = severityMap[result._id];
      if (severityKey) {
        data[severityKey] = result.count;
      }
    });

    return {
      success: true,
      data,
    };
  }

  /**
   * Get severity heatmap data by date and day of week
   * @returns {Promise<Object>} Heatmap data
   */
  async getSeverityHeatmap() {
    const db = getDb();
    const findingsCollection = db.collection(DB_CONFIG.COLLECTIONS.FINDINGS);

    // Get last 4 weeks of data
    const fourWeeksAgo = new Date();
    fourWeeksAgo.setDate(fourWeeksAgo.getDate() - 28);

    const results = await findingsCollection
      .aggregate([
        {
          $match: {
            timestamp: { $gte: fourWeeksAgo },
          },
        },
        {
          $project: {
            date: {
              $dateToString: { format: "%Y-%m-%d", date: "$timestamp" },
            },
            dayOfWeek: { $dayOfWeek: "$timestamp" },
            week: { $week: "$timestamp" },
            confidence: "$details.confidence",
          },
        },
        {
          $group: {
            _id: {
              date: "$date",
              dayOfWeek: "$dayOfWeek",
              week: "$week",
            },
            count: { $sum: 1 },
            avgSeverity: { $avg: "$confidence" },
          },
        },
        {
          $sort: { "_id.date": 1 },
        },
        {
          $project: {
            _id: 0,
            date: "$_id.date",
            dayOfWeek: "$_id.dayOfWeek",
            week: "$_id.week",
            count: 1,
            intensity: {
              $multiply: ["$avgSeverity", { $divide: ["$count", 100] }],
            },
          },
        },
      ])
      .toArray();

    return {
      success: true,
      data: results,
    };
  }

  /**
   * Get exploits grouped by CWE type
   * @returns {Promise<Object>} Exploits by type data
   */
  async getExploitsByType() {
    const db = getDb();
    const exploitsCollection = db.collection(DB_CONFIG.COLLECTIONS.EXPLOITS);

    const results = await exploitsCollection
      .aggregate([
        {
          $group: {
            _id: "$cwe",
            count: { $sum: 1 },
          },
        },
        {
          $sort: { count: -1 },
        },
        {
          $project: {
            _id: 0,
            cwe: "$_id",
            count: 1,
          },
        },
      ])
      .toArray();

    return {
      success: true,
      data: results,
    };
  }

  /**
   * Get exploits grouped by OWASP category
   * @returns {Promise<Object>} Exploits by OWASP data
   */
  async getExploitsByOwasp() {
    const db = getDb();
    const exploitsCollection = db.collection(DB_CONFIG.COLLECTIONS.EXPLOITS);

    // CWE to OWASP Top 10 mapping
    const cweToOwasp = {
      "CWE-79": "Injection",
      "CWE-89": "Injection",
      "CWE-20": "Injection",
      "CWE-78": "Injection",
      "CWE-94": "Injection",
      "CWE-117": "Injection",
      "CWE-119": "Memory Safety",
      "CWE-120": "Memory Safety",
      "CWE-125": "Memory Safety",
      "CWE-787": "Memory Safety",
      "CWE-416": "Memory Safety",
      "CWE-22": "Broken Access Control",
      "CWE-284": "Broken Access Control",
      "CWE-285": "Broken Access Control",
      "CWE-352": "Broken Access Control",
      "CWE-639": "Broken Access Control",
      "CWE-276": "Security Misconfiguration",
      "CWE-732": "Security Misconfiguration",
      "CWE-269": "Security Misconfiguration",
      "CWE-16": "Security Misconfiguration",
      "CWE-252": "Security Misconfiguration",
      "CWE-330": "Insecure Design",
      "CWE-326": "Insecure Design",
      "CWE-327": "Insecure Design",
      "CWE-916": "Insecure Design",
      "CWE-287": "Identification & Authentication Failure",
      "CWE-798": "Identification & Authentication Failure",
      "CWE-259": "Identification & Authentication Failure",
      "CWE-521": "Identification & Authentication Failure",
      "CWE-522": "Identification & Authentication Failure",
    };

    // Get all exploits
    const exploits = await exploitsCollection.find({}).toArray();

    // Initialize OWASP categories
    const owaspCategories = {
      Injection: 0,
      "Memory Safety": 0,
      "Broken Access Control": 0,
      "Security Misconfiguration": 0,
      "Insecure Design": 0,
      "Identification & Authentication Failure": 0,
    };

    // Map CWE to OWASP and count
    exploits.forEach((exploit) => {
      const cwe = exploit.cwe;
      // Extract CWE number from string like "CWE-252: Source Code Execution"
      const cweMatch = cwe.match(/CWE-\d+/);
      if (cweMatch) {
        const cweCode = cweMatch[0];
        const owaspCategory = cweToOwasp[cweCode];
        if (owaspCategory && owaspCategories[owaspCategory] !== undefined) {
          owaspCategories[owaspCategory]++;
        }
      }
    });

    return {
      success: true,
      data: owaspCategories,
    };
  }

  /**
   * Get all analytics data in a single call
   * @returns {Promise<Object>} All analytics data
   */
  async getAllAnalytics() {
    const [reposBySeverity, severityHeatmap, exploitsByType, exploitsByOwasp] =
      await Promise.all([
        this.getReposBySeverity(),
        this.getSeverityHeatmap(),
        this.getExploitsByType(),
        this.getExploitsByOwasp(),
      ]);

    return {
      success: true,
      data: {
        reposBySeverity: reposBySeverity.data,
        severityHeatmap: severityHeatmap.data,
        exploitsByType: exploitsByType.data,
        exploitsByOwasp: exploitsByOwasp.data,
      },
    };
  }
}

export default new AnalyticsService();
