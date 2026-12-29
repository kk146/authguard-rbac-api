# AuthGuard — RBAC & Session API

Zero-dependency Node.js backend service implementing core authentication and authorization patterns.

## Features
- Salted `scrypt` password hashing & timing-safe comparison (`node:crypto`)
- Session issuance, rotation, and revocation (storing only SHA-256 token hashes)
- Role-Based Access Control (`admin`, `member`, `viewer`)
- Sliding-window rate limiter
- Append-only security audit log
- Reference PostgreSQL schema (`sql/schema.sql`)

## Run & Test
```bash
npm test
npm start
```
