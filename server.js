// =============================================
// KWELLY BACKEND - VERSION CORS OUVERT
// =============================================

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();

const CONFIG = {
  PORT: process.env.PORT || 3000,
  NODE_ENV: process.env.NODE_ENV || 'development',
  SUPABASE_URL: process.env.SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
  LYGOS_API_URL: process.env.LYGOS_API_URL || 'https://api.lygos.cm',
  LYGOS_API_KEY: process.env.LYGOS_API_KEY,
  LYGOS_WEBHOOK_SECRET: process.env.LYGOS_WEBHOOK_SECRET,
  PAYMENT_TIMEOUT: 30000
};

// Vérifications
const requiredVars = ['SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'LYGOS_API_KEY', 'LYGOS_WEBHOOK_SECRET'];
requiredVars.forEach(v => {
  if (!process.env[v]) {
    console.error(`❌ Variable manquante: ${v}`);
    process.exit(1);
  }
});

const supabase = createClient(CONFIG.SUPABASE_URL, CONFIG.SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false }
});

// =============================================
// 🔥 CORS COMPLÈTEMENT OUVERT
// =============================================
app.use(cors({
  origin: '*',  // ✅ AUTORISE TOUT
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Accept', 'X-Requested-With'],
  credentials: false
}));

app.options('*', cors());

// =============================================
// Middlewares
// =============================================
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Trop de requêtes' }
}));

const paymentLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  message: { error: 'Limite de paiements atteinte' }
});

app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path} - Origin: ${req.headers.origin || 'none'}`);
  next();
});

// =============================================
// Utilitaires
// =============================================
function generateSecureId(prefix = 'TXN') {
  return `${prefix}-${Date.now()}-${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
}

function validateAmount(amount) {
  const num = parseFloat(amount);
  return !isNaN(num) && num > 0 && num < 10000000;
}

function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validatePhone(phone) {
  return /^\+\d{10,15}$/.test(phone.replace(/\s+/g, ''));
}

function sanitize(str, maxLen = 200) {
  if (typeof str !== 'string') return '';
  return str.trim().slice(0, maxLen).replace(/[<>]/g, '');
}

// =============================================
// Routes
// =============================================
app.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    cors: 'OUVERT',
    environment: CONFIG.NODE_ENV
  });
});

app.post('/api/payment/initialize', paymentLimiter, async (req, res) => {
  const txId = generateSecureId('TXN');
  
  try {
    console.log(`\n🔐 [${txId}] Init paiement`);
    
    const {
      order_id, amount, shop_name, message,
      customer_name, customer_email, customer_phone,
      success_url, failure_url
    } = req.body;
    
    // Validations
    if (!order_id || !amount || !customer_email || !customer_phone) {
      return res.status(400).json({ success: false, error: 'Données manquantes' });
    }
    
    if (!validateAmount(amount)) {
      return res.status(400).json({ success: false, error: 'Montant invalide' });
    }
    
    if (!validateEmail(customer_email)) {
      return res.status(400).json({ success: false, error: 'Email invalide' });
    }
    
    if (!validatePhone(customer_phone)) {
      return res.status(400).json({ success: false, error: 'Téléphone invalide' });
    }
    
    // Vérif commande
    const { data: order, error: orderErr } = await supabase
      .from('orders')
      .select('*')
      .eq('id', order_id)
      .single();
    
    if (orderErr || !order) {
      return res.status(404).json({ success: false, error: 'Commande introuvable' });
    }
    
    if (order.status === 'completed') {
      return res.status(400).json({ success: false, error: 'Déjà payée' });
    }
    
    if (Math.abs(order.total_amount - amount) > 0.01) {
      return res.status(400).json({ success: false, error: 'Montant incorrect' });
    }
    
    console.log(`💳 [${txId}] Appel Lygos`);
    
    const lygosPayload = {
      amount: amount,
      currency: 'XAF',
      description: sanitize(message || `Commande ${order.order_number}`),
      customer: {
        name: sanitize(customer_name),
        email: customer_email,
        phone: customer_phone
      },
      metadata: {
        order_id: order_id,
        order_number: order.order_number,
        shop_id: order.shop_id,
        transaction_id: txId
      },
      callback_url: `${req.protocol}://${req.get('host')}/api/payment/webhook`,
      return_url: success_url,
      cancel_url: failure_url
    };
    
    const lygosRes = await fetch(`${CONFIG.LYGOS_API_URL}/v1/payments/initialize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${CONFIG.LYGOS_API_KEY}`
      },
      body: JSON.stringify(lygosPayload),
      signal: AbortSignal.timeout(CONFIG.PAYMENT_TIMEOUT)
    });
    
    if (!lygosRes.ok) {
      const err = await lygosRes.json().catch(() => ({}));
      throw new Error(err.message || 'Erreur Lygos');
    }
    
    const lygosData = await lygosRes.json();
    console.log(`✅ [${txId}] Lygos OK`);
    
    // Enregistrer transaction
    await supabase.from('payment_transactions').insert([{
      id: txId,
      order_id: order_id,
      shop_id: order.shop_id,
      amount: amount,
      currency: 'XAF',
      provider: 'lygos',
      provider_transaction_id: lygosData.transaction_id || lygosData.id,
      status: 'pending',
      customer_email: customer_email,
      customer_phone: customer_phone,
      metadata: { lygos_response: lygosData }
    }]);
    
    await supabase.from('orders').update({
      status: 'payment_pending',
      payment_transaction_id: txId,
      updated_at: new Date().toISOString()
    }).eq('id', order_id);
    
    res.json({
      success: true,
      transaction_id: txId,
      payment_url: lygosData.payment_url || lygosData.checkout_url,
      message: 'Paiement initialisé'
    });
    
  } catch (error) {
    console.error(`❌ [${txId}]`, error);
    res.status(500).json({
      success: false,
      error: 'Erreur initialisation paiement'
    });
  }
});

app.get('/api/payment/status/:order_id', async (req, res) => {
  try {
    const { data: order } = await supabase
      .from('orders')
      .select('id, status, payment_status')
      .eq('id', req.params.order_id)
      .single();
    
    if (!order) {
      return res.status(404).json({ success: false, error: 'Introuvable' });
    }
    
    res.json({
      success: true,
      order_id: order.id,
      status: order.status,
      payment_status: order.payment_status
    });
  } catch (error) {
    res.status(500).json({ success: false, error: 'Erreur serveur' });
  }
});

// 404
app.use((req, res) => {
  res.status(404).json({ success: false, error: 'Route non trouvée' });
});

// Erreurs
app.use((err, req, res, next) => {
  console.error('❌ Erreur:', err);
  res.status(500).json({
    success: false,
    error: CONFIG.NODE_ENV === 'production' ? 'Erreur serveur' : err.message
  });
});

// =============================================
// Démarrage
// =============================================
const server = app.listen(CONFIG.PORT, () => {
  console.log('\n' + '='.repeat(50));
  console.log('🚀 KWELLY BACKEND - CORS OUVERT');
  console.log('='.repeat(50));
  console.log(`📡 Port: ${CONFIG.PORT}`);
  console.log(`🔓 CORS: TOUTES ORIGINES AUTORISÉES`);
  console.log(`💳 Lygos: ${CONFIG.LYGOS_API_URL}`);
  console.log('='.repeat(50) + '\n');
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));

module.exports = app;
