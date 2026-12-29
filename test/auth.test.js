import test from 'node:test';
import assert from 'node:assert/strict';
import { createAuthService, hashPassword, verifyPassword } from '../src/auth.js';

test('salted scrypt hashes verify accurately', () => {
  const hash = hashPassword('strong-secret');
  assert.equal(verifyPassword('strong-secret', hash), true);
  assert.equal(verifyPassword('wrong-secret', hash), false);
});

test('RBAC denies viewer from admin actions and logs audit events', () => {
  const auth = createAuthService();
  auth.register('v@example.com', 'pw1234', 'viewer');
  const session = auth.login('v@example.com', 'pw1234');
  assert.equal(auth.authorize(session.token, 'viewer').allowed, true);
  assert.equal(auth.authorize(session.token, 'admin').status, 403);
  assert.ok(auth.getAuditLog().some((e) => e.outcome === 'forbidden'));
});

test('session rotation invalidates previous token', () => {
  const auth = createAuthService();
  auth.register('a@example.com', 'pw1234', 'admin');
  const s = auth.login('a@example.com', 'pw1234');
  const next = auth.rotateSession(s.token);
  assert.equal(auth.authorize(s.token, 'viewer').status, 401);
  assert.equal(auth.authorize(next, 'admin').allowed, true);
});
