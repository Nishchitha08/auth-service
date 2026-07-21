/**
 * Auth Service Module - Entry Point
 */

const { AuthService, AuthError } = require("./auth");
const TokenManager = require("./token-manager");
const PasswordHasher = require("./password-hasher");
const { authMiddleware, authorizeRoles } = require("./middleware");

module.exports = {
  AuthService,
  AuthError,
  TokenManager,
  PasswordHasher,
  authMiddleware,
  authorizeRoles,
};
