const express = require('express');
const crypto = require('crypto'); // Built-in Node module
const app = express();

// Use a raw body parser because we need the EXACT bytes to verify the signature
app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));

const PORT = process.env.PORT || 3000;
const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const APP_SECRET = process.env.APP_SECRET; // Get this from Meta Dashboard

// 1. Handshake (Same as your code)
app.get('/webhook', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];

  if (mode && token === VERIFY_TOKEN) {
    res.status(200).send(challenge);
  } else {
    res.status(403).end();
  }
});

// 2. Secure POST Route
app.post('/webhook', (req, res) => {
  // Extract the signature from headers
  const signature = req.headers['x-hub-signature-256'];

  if (!signature) {
    console.warn("No signature found on request.");
    return res.status(401).end();
  }

  // Verify the signature
  const elements = signature.split('=');
  const signatureHash = elements[1];
  
  const expectedHash = crypto
    .createHmac('sha256', APP_SECRET)
    .update(req.rawBody)
    .digest('hex');

  if (signatureHash !== expectedHash) {
    console.error("Invalid Signature! Request rejected.");
    return res.status(401).end();
  }

  // If we get here, the request is AUTHENTICATED
  console.log('Verified Webhook Received:', JSON.stringify(req.body, null, 2));
  
  // Logic: Only send 200 OK after verifying
  res.status(200).end();
});

app.listen(PORT, () => console.log(`Secure webhook listening on port ${PORT}`));