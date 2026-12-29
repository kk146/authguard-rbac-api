import http from 'node:http';
import { createAuthService } from './auth.js';

const auth = createAuthService();
const port = Number(process.env.PORT ?? 4001);

const server = http.createServer((req, res) => {
  res.setHeader('Content-Type', 'application/json');
  if (req.url === '/health') {
    res.end(JSON.stringify({ ok: true, service: 'authguard-rbac-api' }));
    return;
  }
  if (req.url === '/audit') {
    const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
    const check = auth.authorize(token, 'admin');
    res.statusCode = check.status;
    res.end(JSON.stringify(check.allowed ? { events: auth.getAuditLog() } : { error: 'Unauthorized' }));
    return;
  }
  res.statusCode = 404;
  res.end(JSON.stringify({ error: 'Not Found' }));
});

server.listen(port, () => console.log(`AuthGuard API listening on :${port}`));
