/**
 * Rate Limiter
 * In-memory rate limiting for authentication endpoints.
 */

class RateLimiter {
  /**
   * Create a RateLimiter instance.
   * @param {object} options - Configuration
   * @param {number} [options.maxRequests] - Maximum requests per window (default: 10)
   * @param {number} [options.windowMs] - Time window in milliseconds (default: 60000 / 1 min)
   */
  constructor({ maxRequests = 10, windowMs = 60000 } = {}) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.requests = new Map();
  }

  /**
   * Check if a request is allowed for the given key.
   * @param {string} key - Identifier (IP, user ID, etc.)
   * @returns {{ allowed: boolean, remaining: number, resetIn: number }}
   */
  check(key) {
    const now = Date.now();
    const windowStart = now - this.windowMs;

    let timestamps = this.requests.get(key) || [];
    timestamps = timestamps.filter((t) => t > windowStart);

    const remaining = Math.max(0, this.maxRequests - timestamps.length);
    const resetIn = timestamps.length > 0
      ? Math.ceil((timestamps[0] + this.windowMs - now) / 1000)
      : 0;

    if (timestamps.length >= this.maxRequests) {
      this.requests.set(key, timestamps);
      return { allowed: false, remaining: 0, resetIn };
    }

    timestamps.push(now);
    this.requests.set(key, timestamps);

    return { allowed: true, remaining: remaining - 1, resetIn };
  }

  /**
   * Reset the rate limit for a given key.
   * @param {string} key - Identifier to reset
   */
  reset(key) {
    this.requests.delete(key);
  }

  /**
   * Clear all rate limit data.
   */
  clearAll() {
    this.requests.clear();
  }

  /**
   * Check if a key is currently rate limited (read-only, does not consume a request).
   * @param {string} key - Identifier to check
   * @returns {boolean} True if rate limited
   */
  isLimited(key) {
    const now = Date.now();
    const windowStart = now - this.windowMs;
    const timestamps = (this.requests.get(key) || []).filter((t) => t > windowStart);
    return timestamps.length >= this.maxRequests;
  }

  /**
   * Get the number of remaining requests for a key.
   * @param {string} key - Identifier
   * @returns {number} Remaining request count
   */
  getRemaining(key) {
    const now = Date.now();
    const windowStart = now - this.windowMs;
    const timestamps = (this.requests.get(key) || []).filter((t) => t > windowStart);
    return Math.max(0, this.maxRequests - timestamps.length);
  }

  /**
   * Get Express middleware for rate limiting.
   * @param {Function} [keyFn] - Function to derive key from request (default: req.ip)
   * @returns {Function} Express middleware
   */
  middleware(keyFn = (req) => req.ip) {
    return (req, res, next) => {
      const key = keyFn(req);
      const result = this.check(key);

      res.set("X-RateLimit-Limit", this.maxRequests.toString());
      res.set("X-RateLimit-Remaining", result.remaining.toString());

      if (!result.allowed) {
        res.set("Retry-After", result.resetIn.toString());
        return res.status(429).json({
          error: "Too many requests",
          code: "RATE_LIMITED",
          retryAfter: result.resetIn,
        });
      }

      next();
    };
  }
}

module.exports = RateLimiter;
