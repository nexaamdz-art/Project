import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import registerHandler from './api/register.js';
import verifyEmailHandler from './api/verify-email.js';
import configHandler from './api/config.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = 3000;

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));

app.post('/api/register', (req, res) => {
  void registerHandler(req, res);
});

app.get('/api/verify-email', (req, res) => {
  void verifyEmailHandler(req, res);
});

app.get('/api/config', (req, res) => {
  configHandler(req, res);
});

if (process.env.NODE_ENV !== 'production') {
  const { createServer: createViteServer } = await import('vite');
  const vite = await createViteServer({
    server: { middlewareMode: true, hmr: false },
    appType: 'spa',
  });
  app.use(vite.middlewares);
} else {
  const distDir = path.resolve(__dirname, 'dist');
  app.use(express.static(distDir));
  app.get('*', (_req, res) => {
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server listening on http://0.0.0.0:${PORT}`);
});
