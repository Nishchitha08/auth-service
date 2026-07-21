/**
 * Token Manager
 * Handles JWT token generation and verification.
 */

const crypto = require("crypto");

class TokenManager {
  /**
   * Create a TokenManager instance.
   * @param {string} secret - Secret key for signing tokens
   * @param {number} accessTokenExpiry - Access token expiry in seconds
   * @param {number} [refreshTokenExpiry] - Refresh token expiry in seconds (default: 7 days)
   */
  constructor(secret, accessTokenExpiry = 3600, refreshTokenExpiry = 604800) {
    this.secret = secret;
    this.accessTokenExpiry = accessTokenExpiry;
    this.refreshTokenExpiry = refreshTokenExpiry;
  }

  /**
   * Generate an access token and refresh token pair.
   * @param {object} payload - Token payload (userId, email, role)
   * @returns {{ accessToken: string, refreshToken: string, expiresIn: number }}
   */
  generateTokenPair(payload) {
    const accessToken = this._generateToken(payload, this.accessTokenExpiry);
    const refreshToken = this._generateToken(
      { userId: payload.userId, type: "refresh" },
      this.refreshTokenExpiry
    );

    return {
      accessToken,
      refreshToken,
      expiresIn: this.accessTokenExpiry,
    };
  }

  /**
   * Verify an access token.
   * @param {string} token - Token to verify
   * @returns {object|null} Decoded payload or null if invalid
   */
  verifyAccessToken(token) {
    return this._verifyToken(token);
  }

  /**
   * Verify a refresh token.
   * @param {string} token - Token to verify
   * @returns {object|null} Decoded payload or null if invalid
   */
  verifyRefreshToken(token) {
    const payload = this._verifyToken(token);
    if (payload && payload.type === "refresh") {
      return payload;
    }
    return null;
  }

  /**
   * Generate a simple JWT-like token (base64 encoded with HMAC signature).
   * Note: In production, use a proper JWT library like jsonwebtoken.
   * @param {object} payload - Data to encode
   * @param {number} expiresIn - Expiry in seconds
   * @returns {string} Signed token
   */
  _generateToken(payload, expiresIn) {
    const header = { alg: "HS256", typ: "JWT" };
    const now = Math.floor(Date.now() / 1000);

    const tokenPayload = {
      ...payload,
      iat: now,
      exp: now + expiresIn,
      jti: crypto.randomUUID(),
    };

    const headerEncoded = this._base64UrlEncode(JSON.stringify(header));
    const payloadEncoded = this._base64UrlEncode(JSON.stringify(tokenPayload));
    const signature = this._sign(`${headerEncoded}.${payloadEncoded}`);

    return `${headerEncoded}.${payloadEncoded}.${signature}`;
  }

  /**
   * Verify and decode a token.
   * @param {string} token - Token to verify
   * @returns {object|null} Decoded payload or null
   */
  _verifyToken(token) {
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;

      const [headerEncoded, payloadEncoded, signature] = parts;

      // Verify signature
      const expectedSignature = this._sign(`${headerEncoded}.${payloadEncoded}`);
      if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSignature))) {
        return null;
      }

      // Decode payload
      const payload = JSON.parse(this._base64UrlDecode(payloadEncoded));

      // Check expiry
      const now = Math.floor(Date.now() / 1000);
      if (payload.exp && payload.exp < now) {
        return null;
      }

      return payload;
    } catch {
      return null;
    }
  }

  /** Create HMAC signature. */
  _sign(data) {
    return crypto
      .createHmac("sha256", this.secret)
      .update(data)
      .digest("base64url");
  }

  /** Base64 URL encode. */
  _base64UrlEncode(str) {
    return Buffer.from(str).toString("base64url");
  }

  /** Base64 URL decode. */
  _base64UrlDecode(str) {
    return Buffer.from(str, "base64url").toString("utf8");
  }
}

module.exports = TokenManager;
