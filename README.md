# Auth Service

A basic authentication service module with JWT token management, password hashing, and Express middleware.

## Features

- User registration and login with password validation
- JWT access/refresh token pair generation
- PBKDF2 password hashing with timing-safe comparison
- Account lockout after failed login attempts
- Express middleware for route protection
- Role-based authorization

## Usage

```js
const { AuthService, authMiddleware, authorizeRoles } = require("./auth-service");

// Initialize auth service
const auth = new AuthService({
  userStore: myUserStore, // your user DB interface
  jwtSecret: process.env.JWT_SECRET,
  tokenExpiry: 3600,
  maxLoginAttempts: 5,
});

// Register a user
const result = await auth.register({
  email: "user@example.com",
  password: "SecureP@ss1",
  firstName: "Jane",
  lastName: "Doe",
});

// Login
const { user, accessToken, refreshToken } = await auth.login("user@example.com", "SecureP@ss1");

// Protect routes (Express)
app.get("/api/profile", authMiddleware(process.env.JWT_SECRET), (req, res) => {
  res.json(req.user);
});

// Role-based access
app.delete("/api/users/:id", authMiddleware(secret), authorizeRoles("admin"), handler);
```
