/**
 * Password Hasher
 * Secure password hashing using PBKDF2 (built-in Node.js crypto).
 */

const crypto = require("crypto");

class PasswordHasher {
  /**
   * Create a PasswordHasher instance.
   * @param {object} [options] - Hashing options
   * @param {number} [options.iterations] - PBKDF2 iterations (default: 100000)
   * @param {number} [options.keyLength] - Derived key length (default: 64)
   * @param {string} [options.digest] - Hash digest algorithm (default: sha512)
   * @param {number} [options.saltLength] - Salt length in bytes (default: 32)
   */
  constructor({ iterations = 100000, keyLength = 64, digest = "sha512", saltLength = 32 } = {}) {
    this.iterations = iterations;
    this.keyLength = keyLength;
    this.digest = digest;
    this.saltLength = saltLength;
  }

  /**
   * Hash a password.
   * @param {string} password - Plain text password
   * @returns {Promise<string>} Hashed password string (salt:hash format)
   */
  async hash(password) {
    return new Promise((resolve, reject) => {
      const salt = crypto.randomBytes(this.saltLength).toString("hex");

      crypto.pbkdf2(
        password,
        salt,
        this.iterations,
        this.keyLength,
        this.digest,
        (err, derivedKey) => {
          if (err) return reject(err);
          resolve(`${salt}:${derivedKey.toString("hex")}`);
        }
      );
    });
  }

  /**
   * Verify a password against a hash.
   * @param {string} password - Plain text password to verify
   * @param {string} storedHash - Stored hash string (salt:hash format)
   * @returns {Promise<boolean>} True if password matches
   */
  async verify(password, storedHash) {
    return new Promise((resolve, reject) => {
      const [salt, hash] = storedHash.split(":");

      if (!salt || !hash) {
        return resolve(false);
      }

      crypto.pbkdf2(
        password,
        salt,
        this.iterations,
        this.keyLength,
        this.digest,
        (err, derivedKey) => {
          if (err) return reject(err);

          const derivedHex = derivedKey.toString("hex");
          // Use timing-safe comparison to prevent timing attacks
          const isValid =
            hash.length === derivedHex.length &&
            crypto.timingSafeEqual(Buffer.from(hash, "hex"), derivedKey);

          resolve(isValid);
        }
      );
    });
  }
}

module.exports = PasswordHasher;
