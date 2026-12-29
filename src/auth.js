import crypto from 'node:crypto';

const ROLE_LEVEL = { viewer: 1, member: 2, admin: 3 };

export function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, stored) {
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

export function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function createAuthService({ maxPerMinute = 60 } = {}) {
  const users = new Map();
  const sessions = new Map();
  const audit = [];
  const hits = new Map();

  const log = (action, outcome, meta = {}) => {
    audit.push({ at: new Date().toISOString(), action, outcome, ...meta });
  };

  return {
    register(email, password, role = 'member') {
      if (!ROLE_LEVEL[role]) throw new Error('Invalid role');
      if (users.has(email)) throw new Error('User already exists');
      const user = { id: crypto.randomUUID(), email, passwordHash: hashPassword(password), role };
      users.set(email, user);
      log('register', 'ok', { email, role });
      return { id: user.id, email: user.email, role: user.role };
    },
    login(email, password) {
      const user = users.get(email);
      if (!user || !verifyPassword(password, user.passwordHash)) {
        log('login', 'denied', { email });
        return null;
      }
      const token = crypto.randomBytes(24).toString('base64url');
      sessions.set(sha256(token), { userId: user.id, email: user.email, role: user.role, revoked: false });
      log('login', 'ok', { email });
      return { token, user: { id: user.id, email: user.email, role: user.role } };
    },
    rotateSession(oldToken) {
      const oldHash = sha256(oldToken);
      const sess = sessions.get(oldHash);
      if (!sess || sess.revoked) return null;
      sess.revoked = true;
      const newToken = crypto.randomBytes(24).toString('base64url');
      sessions.set(sha256(newToken), { ...sess, revoked: false });
      log('rotate', 'ok', { email: sess.email });
      return newToken;
    },
    authorize(token, minRole = 'viewer') {
      const sess = sessions.get(sha256(token ?? ''));
      if (!sess || sess.revoked) {
        log('authorize', 'unauthenticated');
        return { allowed: false, status: 401 };
      }
      if ((ROLE_LEVEL[sess.role] ?? 0) < (ROLE_LEVEL[minRole] ?? 99)) {
        log('authorize', 'forbidden', { email: sess.email, required: minRole });
        return { allowed: false, status: 403 };
      }
      return { allowed: true, status: 200, user: sess };
    },
    allowRate(key, now = Date.now()) {
      const list = (hits.get(key) ?? []).filter((t) => now - t < 60_000);
      if (list.length >= maxPerMinute) return false;
      list.push(now);
      hits.set(key, list);
      return true;
    },
    getAuditLog() {
      return [...audit];
    },
  };
}
