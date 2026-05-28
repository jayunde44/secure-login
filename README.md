# Secure Login System

A production-ready secure login web app built with Node.js, Express, and MySQL.

## Features
- User registration with **bcrypt** hashed passwords (12 salt rounds)
- Input validation and SQL injection protection (parameterized queries)
- Session management with MySQL session store + httpOnly cookies
- Rate limiting (20 requests per 15 min on auth routes)
- Security headers via `helmet`
- **Two-Factor Authentication (2FA)** with TOTP (Google Authenticator / Authy)

## Tech Stack
- **Backend**: Node.js + Express
- **Database**: MySQL
- **Auth**: bcrypt, express-session, speakeasy (TOTP)
- **Security**: helmet, express-rate-limit, express-validator

---

## Setup

### 1. Clone and install
```bash
git clone <your-repo>
cd secure-login
npm install
```

### 2. Set up MySQL database
```bash
mysql -u root -p < db/schema.sql
```

### 3. Configure environment
```bash
cp .env.example .env
```
Edit `.env` with your MySQL credentials and a strong session secret.

### 4. Start the server
```bash
npm start
# or for development with auto-reload:
npm run dev
```

Visit: `http://localhost:3000`

---

## Project Structure
```
secure-login/
├── server.js           # Express app, session, middleware
├── package.json
├── .env.example        # Copy to .env and fill in values
├── db/
│   ├── schema.sql      # Run this to create DB and tables
│   └── connection.js   # MySQL connection pool
├── middleware/
│   └── auth.js         # requireAuth / requireNoAuth
├── routes/
│   └── auth.js         # All auth endpoints
└── public/
    ├── index.html      # Login page
    ├── register.html   # Register page
    └── dashboard.html  # Protected dashboard + 2FA setup
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/register` | Register new user |
| POST | `/api/auth/login` | Login |
| POST | `/api/auth/verify-2fa` | Verify TOTP token after login |
| POST | `/api/auth/setup-2fa` | Generate 2FA QR code (auth required) |
| POST | `/api/auth/confirm-2fa` | Enable 2FA after scanning QR (auth required) |
| POST | `/api/auth/logout` | Logout and destroy session |
| GET  | `/api/auth/me` | Get current session info (auth required) |

## Security Notes
- Set `cookie.secure = true` in `server.js` when using HTTPS in production
- Change `SESSION_SECRET` in `.env` to a long random string
- Never commit your `.env` file (it's in `.gitignore`)

## .gitignore
Make sure your `.gitignore` includes:
```
node_modules/
.env
```
