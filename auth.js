/**
 * Authentication Service
 * Handles user authentication, token generation, and session management.
 */

const crypto = require("crypto");
const TokenManager = require("./token-manager");
const PasswordHasher = require("./password-hasher");

class AuthService {
  /**
   * Create an AuthService instance.
   * @param {object} options - Configuration
   * @param {object} options.userStore - User storage interface
   * @param {string} options.jwtSecret - Secret for JWT signing
   * @param {number} [options.tokenExpiry] - Token expiry in seconds (default: 1 hour)
   * @param {number} [options.maxLoginAttempts] - Max failed login attempts before lockout
   * @param {number} [options.lockoutDuration] - Lockout duration in minutes
   */
  constructor({
    userStore,
    jwtSecret,
    tokenExpiry = 3600,
    maxLoginAttempts = 5,
    lockoutDuration = 15,
  }) {
    this.userStore = userStore;
    this.tokenManager = new TokenManager(jwtSecret, tokenExpiry);
    this.passwordHasher = new PasswordHasher();
    this.maxLoginAttempts = maxLoginAttempts;
    this.lockoutDuration = lockoutDuration;
    this.loginAttempts = new Map(); // email -> { count, lastAttempt }
  }

  /**
   * Register a new user.
   * @param {object} userData - User registration data
   * @param {string} userData.email - User email
   * @param {string} userData.password - User password
   * @param {string} userData.firstName - First name
   * @param {string} userData.lastName - Last name
   * @returns {Promise<object>} Created user and token
   */
  async register({ email, password, firstName, lastName }) {
    // Check if user already exists
    const existingUser = await this.userStore.findByEmail(email);
    if (existingUser) {
      throw new AuthError("User with this email already exists", "USER_EXISTS");
    }

    // Validate password strength
    const passwordValidation = this.validatePassword(password);
    if (!passwordValidation.valid) {
      throw new AuthError(passwordValidation.errors.join("; "), "WEAK_PASSWORD");
    }

    // Hash password and create user
    const hashedPassword = await this.passwordHasher.hash(password);
    const user = await this.userStore.create({
      email: email.toLowerCase().trim(),
      password: hashedPassword,
      firstName,
      lastName,
      role: "user",
      isActive: true,
    });

    // Generate tokens
    const tokens = this.tokenManager.generateTokenPair({
      userId: user.id,
      email: user.email,
      role: user.role,
    });

    return {
      user: this._sanitizeUser(user),
      ...tokens,
    };
  }

  /**
   * Authenticate a user with email and password.
   * @param {string} email - User email
   * @param {string} password - User password
   * @returns {Promise<object>} User data and tokens
   */
  async login(email, password) {
    const normalizedEmail = email.toLowerCase().trim();

    // Check for account lockout
    if (this._isLockedOut(normalizedEmail)) {
      const remaining = this._getLockoutRemaining(normalizedEmail);
      throw new AuthError(
        `Account locked. Try again in ${remaining} minutes.`,
        "ACCOUNT_LOCKED"
      );
    }

    // Find user
    const user = await this.userStore.findByEmail(normalizedEmail);
    if (!user) {
      this._recordFailedAttempt(normalizedEmail);
      throw new AuthError("Invalid email or password", "INVALID_CREDENTIALS");
    }

    // Check if account is active
    if (!user.isActive) {
      throw new AuthError("Account is deactivated", "ACCOUNT_INACTIVE");
    }

    // Verify password
    const isValid = await this.passwordHasher.verify(password, user.password);
    if (!isValid) {
      this._recordFailedAttempt(normalizedEmail);
      throw new AuthError("Invalid email or password", "INVALID_CREDENTIALS");
    }

    // Clear login attempts on success
    this.loginAttempts.delete(normalizedEmail);

    // Generate tokens
    const tokens = this.tokenManager.generateTokenPair({
      userId: user.id,
      email: user.email,
      role: user.role,
    });

    return {
      user: this._sanitizeUser(user),
      ...tokens,
    };
  }

  /**
   * Refresh an access token using a refresh token.
   * @param {string} refreshToken - Refresh token
   * @returns {object} New token pair
   */
  async refresh(refreshToken) {
    const payload = this.tokenManager.verifyRefreshToken(refreshToken);
    if (!payload) {
      throw new AuthError("Invalid or expired refresh token", "INVALID_TOKEN");
    }

    const user = await this.userStore.findById(payload.userId);
    if (!user || !user.isActive) {
      throw new AuthError("User not found or inactive", "USER_INVALID");
    }

    return this.tokenManager.generateTokenPair({
      userId: user.id,
      email: user.email,
      role: user.role,
    });
  }

  /**
   * Validate password strength.
   * @param {string} password - Password to validate
   * @returns {{ valid: boolean, errors: string[] }}
   */
  validatePassword(password) {
    const errors = [];

    if (!password || password.length < 8) {
      errors.push("Password must be at least 8 characters");
    }
    if (!/[A-Z]/.test(password)) {
      errors.push("Password must contain at least one uppercase letter");
    }
    if (!/[a-z]/.test(password)) {
      errors.push("Password must contain at least one lowercase letter");
    }
    if (!/[0-9]/.test(password)) {
      errors.push("Password must contain at least one number");
    }
    if (!/[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(password)) {
      errors.push("Password must contain at least one special character");
    }

    return { valid: errors.length === 0, errors };
  }

  /** Record a failed login attempt. */
  _recordFailedAttempt(email) {
    const current = this.loginAttempts.get(email) || { count: 0, lastAttempt: null };
    current.count += 1;
    current.lastAttempt = Date.now();
    this.loginAttempts.set(email, current);
  }

  /** Check if an account is locked out. */
  _isLockedOut(email) {
    const attempts = this.loginAttempts.get(email);
    if (!attempts || attempts.count < this.maxLoginAttempts) return false;

    const lockoutMs = this.lockoutDuration * 60 * 1000;
    return Date.now() - attempts.lastAttempt < lockoutMs;
  }

  /** Get remaining lockout time in minutes. */
  _getLockoutRemaining(email) {
    const attempts = this.loginAttempts.get(email);
    if (!attempts) return 0;
    const lockoutMs = this.lockoutDuration * 60 * 1000;
    const elapsed = Date.now() - attempts.lastAttempt;
    return Math.ceil((lockoutMs - elapsed) / 60000);
  }

  /** Remove sensitive fields from user object. */
  _sanitizeUser(user) {
    const { password, ...sanitized } = user;
    return sanitized;
  }
}

/**
 * Custom authentication error.
 */
class AuthError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "AuthError";
    this.code = code;
  }
}

module.exports = { AuthService, AuthError };
