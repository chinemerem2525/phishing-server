import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import { classifyEmail } from './src/model/phishingModel.js';

const app = express();

// Adjust origin as needed (Angular default dev server)
app.use(cors({ origin: ['http://localhost:4200'], methods: ['POST', 'OPTIONS'] }));
app.use(helmet());
app.use(express.json({ limit: '1mb' }));
app.use(morgan('dev'));

app.get('/', (req, res) => {
  res.json({ ok: true, service: 'phishing-detector', version: '1.0.0' });
});

app.post('/api/classify', (req, res) => {
  try {
    const { subject = '', body = '', from = '', headers = '' } = req.body || {};
    const result = classifyEmail({ subject, body, from, headers });
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(400).json({ error: 'Bad request', details: String(err) });
  }
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Phishing API listening on http://localhost:${PORT}`));
