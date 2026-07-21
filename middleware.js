/**
 * Authentication Middleware
 * Express-compatible middleware for protecting routes.
 */

const TokenManager = require("./token-manager");

/**
 * Create an authentication middleware.
 * @param {string} jwtSecret - JWT secret for token verification
 * @returns {Function} Express middleware function
 */
function authMiddleware(jwtSecret) {
  const tokenManager = new TokenManager(jwtSecret);

  return (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({
        error: "Authentication required",
        code: "NO_TOKEN",
      });
    }

    const [scheme, token] = authHeader.split(" ");

    if (scheme !== "Bearer" || !token) {
      return res.status(401).json({
        error: "Invalid authorization format. Use: Bearer <token>",
        code: "INVALID_FORMAT",
      });
    }

    const payload = tokenManager.verifyAccessToken(token);

    if (!payload) {
      return res.status(401).json({
        error: "Invalid or expired token",
        code: "INVALID_TOKEN",
      });
    }

    // Attach user info to request
    req.user = {
      userId: payload.userId,
      email: payload.email,
      role: payload.role,
    };

    next();
  };
}

/**
 * Create a role-based authorization middleware.
 * @param {...string} allowedRoles - Roles allowed to access the route
 * @returns {Function} Express middleware function
 */
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: "Authentication required",
        code: "NO_USER",
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: "Insufficient permissions",
        code: "FORBIDDEN",
        requiredRoles: allowedRoles,
      });
    }

    next();
  };
}

module.exports = {
  authMiddleware,
  authorizeRoles,
};
