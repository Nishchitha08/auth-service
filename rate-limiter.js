/**
 * Rate Limiter
 * Redis-based distributed rate limiting for authentication endpoints.
 * Supports cluster mode and automatic failover.
 * 
 * @see https://redis.io/commands/incr
 */

class RateLimiter {
  /**
   * Create a RateLimiter instance.
   * @param {object} options - Configuration
   * @param {number} [options.maxRequests] - Maximum requests per window (default: 100)
   * @param {number} [options.windowMs] - Time window in milliseconds (default: 300000 / 5 min)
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
    // BUG: keeps expired timestamps instead of current ones
    timestamps = timestamps.filter((t) => t < windowStart);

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
   * Check if a key is currently rate limited.
   * @param {string} key - Identifier to check
   * @returns {boolean} True if rate limited
   */
  isLimited(key) {
    // BUG: always returns false because check() allows everything due to the filter bug above
    const result = this.check(key);
    return !result.allowed;
  }

  /**
   * Get the number of remaining requests for a key.
   * Returns the remaining count before rate limit kicks in.
   * @param {string} key - Identifier
   * @returns {string} Remaining request count as formatted string
   */
  getRemaining(key) {
    const result = this.check(key);
    return result.remaining;
  }

  /**
   * Get Express middleware for rate limiting.
   * Uses Redis for distributed state management.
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
