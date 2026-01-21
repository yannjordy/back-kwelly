// =============================================
// KWELLY SECURE BACKEND - API GATEWAY
// =============================================

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();

// =============================================
// CONFIGURATION SÉCURISÉE
// =============================================

const CONFIG = {
  PORT: process.env.PORT || 3000,
  NODE_ENV: process.env.NODE_ENV || 'development',
  
  SUPABASE_URL: process.env.SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
  
  LYGOS_API_URL: process.env.LYGOS_API_URL || 'https://api.lygos.cm',
  LYGOS_API_KEY: process.env.LYGOS_API_KEY,
  LYGOS_WEBHOOK_SECRET: process.env.LYGOS_WEBHOOK_SECRET,
  
  // 🔥 CORRECTION CORS - Liste complète des origines autorisées
  ALLOWED_ORIGINS: process.env.ALLOWED_ORIGINS?.split(',') || [
    'http://localhost:8000',
    'http://localhost:5500',
    'http://localhost:3000',
    'http://127.0.0.1:5500',
    'http://127.0.0.1:8000',
    'https://kwelly.onrender.com',
    'https://odashop.netlify.app',
    'https://claude.site',
    'https://claude.ai'
  ],
  
  RATE_LIMIT_WINDOW: 15 * 60 * 1000,
  RATE_LIMIT_MAX: 100,
  
  PAYMENT_TIMEOUT: 30000,
  DB_TIMEOUT: 10000
};

// Vérification variables obligatoires
const requiredEnvVars = [
  'SUPABASE_URL',
  'SUPABASE_SERVICE_ROLE_KEY',
  'LYGOS_API_KEY',
  'LYGOS_WEBHOOK_SECRET'
];

requiredEnvVars.forEach(varName => {
  if (!process.env[varName]) {
    console.error(`❌ Variable d'environnement manquante: ${varName}`);
    process.exit(1);
  }
});

// Init Supabase
const supabase = createClient(
  CONFIG.SUPABASE_URL,
  CONFIG.SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: { persistSession: false },
    db: { schema: 'public' }
  }
);

// =============================================
// MIDDLEWARES DE SÉCURITÉ
// =============================================

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https:"]
    }
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  }
}));

// 🔥 CORRECTION CORS - Configuration améliorée
app.use(cors({
  origin: (origin, callback) => {
    // Autoriser les requêtes sans origin (Postman, curl, mobile apps)
    if (!origin) {
      console.log('✅ Requête sans origin autorisée (Postman/curl/mobile)');
      return callback(null, true);
    }
    
    // Vérifier si l'origine est dans la liste autorisée
    if (CONFIG.ALLOWED_ORIGINS.includes(origin)) {
      console.log(`✅ Origin autorisée: ${origin}`);
      return callback(null, true);
    }
    
    // Logging détaillé pour debug
    console.warn(`⚠️ Origin refusée: ${origin}`);
    console.log(`📋 Origins autorisées:`, CONFIG.ALLOWED_ORIGINS);
    
    // Retourner une erreur avec plus de détails
    const error = new Error('CORS_NOT_ALLOWED');
    error.origin = origin;
    error.allowedOrigins = CONFIG.ALLOWED_ORIGINS;
    callback(error);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Accept', 'X-Requested-With'],
  exposedHeaders: ['Content-Range', 'X-Content-Range'],
  maxAge: 86400 // 24 heures - réduit les requêtes preflight
}));

// OPTIONS preflight pour toutes les routes
app.options('*', cors());

app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

const limiter = rateLimit({
  windowMs: CONFIG.RATE_LIMIT_WINDOW,
  max: CONFIG.RATE_LIMIT_MAX,
  message: { error: 'Trop de requêtes, réessayez plus tard' },
  standardHeaders: true,
  legacyHeaders: false,
  // Skip rate limit pour les requêtes de health check
  skip: (req) => req.path === '/health'
});
app.use(limiter);

const paymentLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  skipSuccessfulRequests: false,
  message: { error: 'Limite de paiements atteinte' }
});

// Logging amélioré
app.use((req, res, next) => {
  const timestamp = new Date().toISOString();
  const sanitizedBody = { ...req.body };
  
  ['customer_email', 'customer_phone', 'api_key'].forEach(field => {
    if (sanitizedBody[field]) {
      sanitizedBody[field] = '***REDACTED***';
    }
  });
  
  console.log(`[${timestamp}] ${req.method} ${req.path}`, {
    origin: req.headers.origin || 'no-origin',
    ip: req.ip,
    userAgent: req.get('user-agent')?.substring(0, 50) || 'unknown'
  });
  
  next();
});

// =============================================
// UTILITAIRES
// =============================================

function generateSecureId(prefix = 'TXN') {
  const timestamp = Date.now();
  const random = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `${prefix}-${timestamp}-${random}`;
}

function verifyWebhookSignature(payload, signature) {
  const expectedSignature = crypto
    .createHmac('sha256', CONFIG.LYGOS_WEBHOOK_SECRET)
    .update(JSON.stringify(payload))
    .digest('hex');
  
  return crypto.timingSafeEqual(
    Buffer.from(signature),
    Buffer.from(expectedSignature)
  );
}

function validateAmount(amount) {
  const num = parseFloat(amount);
  return !isNaN(num) && num > 0 && num < 10000000;
}

function validateEmail(email) {
  const regex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return regex.test(email);
}

function validatePhone(phone) {
  const cleaned = phone.replace(/\s+/g, '');
  return /^\+\d{10,15}$/.test(cleaned);
}

function sanitizeString(str, maxLength = 200) {
  if (typeof str !== 'string') return '';
  return str.trim().slice(0, maxLength).replace(/[<>]/g, '');
}

// =============================================
// ROUTES
// =============================================

app.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    version: '1.0.0',
    environment: CONFIG.NODE_ENV,
    cors: {
      configured: true,
      allowedOrigins: CONFIG.ALLOWED_ORIGINS.length
    }
  });
});

app.post('/api/payment/initialize', paymentLimiter, async (req, res) => {
  const transactionId = generateSecureId('TXN');
  
  try {
    console.log(`\n🔐 [${transactionId}] Initialisation paiement`);
    
    const {
      order_id,
      amount,
      shop_name,
      message,
      customer_name,
      customer_email,
      customer_phone,
      success_url,
      failure_url
    } = req.body;
    
    if (!order_id || !amount || !customer_email || !customer_phone) {
      console.error(`❌ [${transactionId}] Données manquantes`);
      return res.status(400).json({
        success: false,
        error: 'Données manquantes ou invalides'
      });
    }
    
    if (!validateAmount(amount)) {
      console.error(`❌ [${transactionId}] Montant invalide: ${amount}`);
      return res.status(400).json({
        success: false,
        error: 'Montant invalide'
      });
    }
    
    if (!validateEmail(customer_email)) {
      console.error(`❌ [${transactionId}] Email invalide`);
      return res.status(400).json({
        success: false,
        error: 'Email invalide'
      });
    }
    
    if (!validatePhone(customer_phone)) {
      console.error(`❌ [${transactionId}] Téléphone invalide`);
      return res.status(400).json({
        success: false,
        error: 'Téléphone invalide'
      });
    }
    
    console.log(`🔍 [${transactionId}] Vérification commande ${order_id}`);
    
    const { data: order, error: orderError } = await supabase
      .from('orders')
      .select('*')
      .eq('id', order_id)
      .single();
    
    if (orderError || !order) {
      console.error(`❌ [${transactionId}] Commande introuvable:`, orderError);
      return res.status(404).json({
        success: false,
        error: 'Commande introuvable'
      });
    }
    
    if (order.status === 'completed') {
      console.warn(`⚠️ [${transactionId}] Commande déjà payée`);
      return res.status(400).json({
        success: false,
        error: 'Commande déjà payée'
      });
    }
    
    if (Math.abs(order.total_amount - amount) > 0.01) {
      console.error(`❌ [${transactionId}] Montant incorrect:`, {
        expected: order.total_amount,
        received: amount
      });
      
      await supabase.from('security_logs').insert([{
        event_type: 'amount_mismatch',
        order_id: order_id,
        expected_amount: order.total_amount,
        received_amount: amount,
        ip_address: req.ip,
        user_agent: req.get('user-agent')
      }]);
      
      return res.status(400).json({
        success: false,
        error: 'Montant incorrect'
      });
    }
    
    console.log(`✅ [${transactionId}] Validation réussie`);
    console.log(`💳 [${transactionId}] Appel API Lygos`);
    
    const lygosPayload = {
      amount: amount,
      currency: 'XAF',
      description: sanitizeString(message || `Commande ${order.order_number}`),
      customer: {
        name: sanitizeString(customer_name),
        email: customer_email,
        phone: customer_phone
      },
      metadata: {
        order_id: order_id,
        order_number: order.order_number,
        shop_id: order.shop_id,
        transaction_id: transactionId
      },
      callback_url: `${req.protocol}://${req.get('host')}/api/payment/webhook`,
      return_url: success_url,
      cancel_url: failure_url
    };
    
    const lygosResponse = await fetch(`${CONFIG.LYGOS_API_URL}/v1/payments/initialize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${CONFIG.LYGOS_API_KEY}`,
        'X-API-Version': '1.0'
      },
      body: JSON.stringify(lygosPayload),
      signal: AbortSignal.timeout(CONFIG.PAYMENT_TIMEOUT)
    });
    
    if (!lygosResponse.ok) {
      const errorData = await lygosResponse.json().catch(() => ({}));
      console.error(`❌ [${transactionId}] Erreur Lygos:`, errorData);
      throw new Error(errorData.message || 'Erreur API Lygos');
    }
    
    const lygosData = await lygosResponse.json();
    console.log(`✅ [${transactionId}] Réponse Lygos:`, lygosData);
    
    const { error: txError } = await supabase
      .from('payment_transactions')
      .insert([{
        id: transactionId,
        order_id: order_id,
        shop_id: order.shop_id,
        amount: amount,
        currency: 'XAF',
        provider: 'lygos',
        provider_transaction_id: lygosData.transaction_id || lygosData.id,
        status: 'pending',
        customer_email: customer_email,
        customer_phone: customer_phone,
        metadata: {
          lygos_response: lygosData,
          ip_address: req.ip,
          user_agent: req.get('user-agent')
        }
      }]);
    
    if (txError) {
      console.error(`❌ [${transactionId}] Erreur DB:`, txError);
    }
    
    await supabase
      .from('orders')
      .update({
        status: 'payment_pending',
        payment_transaction_id: transactionId,
        updated_at: new Date().toISOString()
      })
      .eq('id', order_id);
    
    console.log(`✅ [${transactionId}] Paiement initialisé avec succès`);
    
    res.json({
      success: true,
      transaction_id: transactionId,
      payment_url: lygosData.payment_url || lygosData.checkout_url,
      message: 'Paiement initialisé'
    });
    
  } catch (error) {
    console.error(`❌ [${transactionId}] Erreur fatale:`, error);
    
    await supabase.from('error_logs').insert([{
      transaction_id: transactionId,
      error_type: error.name,
      error_message: error.message,
      stack_trace: error.stack,
      request_body: req.body,
      ip_address: req.ip
    }]).catch(console.error);
    
    res.status(500).json({
      success: false,
      error: 'Erreur lors de l\'initialisation du paiement'
    });
  }
});

app.post('/api/payment/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  try {
    console.log('\n🔔 Webhook Lygos reçu');
    
    const signature = req.headers['x-lygos-signature'] || req.headers['x-webhook-signature'];
    
    if (!signature) {
      console.error('❌ Webhook sans signature');
      return res.status(401).json({ error: 'Signature manquante' });
    }
    
    const payload = JSON.parse(req.body.toString());
    
    if (!verifyWebhookSignature(payload, signature)) {
      console.error('❌ Signature webhook invalide');
      
      await supabase.from('security_logs').insert([{
        event_type: 'invalid_webhook_signature',
        payload: payload,
        signature: signature,
        ip_address: req.ip
      }]);
      
      return res.status(401).json({ error: 'Signature invalide' });
    }
    
    console.log('✅ Signature vérifiée');
    
    const {
      transaction_id,
      status,
      order_id,
      amount,
      metadata
    } = payload;
    
    console.log(`📦 Webhook pour transaction ${transaction_id}:`, status);
    
    const { error: txUpdateError } = await supabase
      .from('payment_transactions')
      .update({
        status: status,
        completed_at: status === 'success' ? new Date().toISOString() : null,
        webhook_data: payload,
        updated_at: new Date().toISOString()
      })
      .eq('provider_transaction_id', transaction_id);
    
    if (txUpdateError) {
      console.error('❌ Erreur mise à jour transaction:', txUpdateError);
    }
    
    if (status === 'success' || status === 'completed') {
      console.log('✅ Paiement confirmé');
      
      const { data: order, error: orderError } = await supabase
        .from('orders')
        .update({
          status: 'completed',
          payment_status: 'paid',
          paid_at: new Date().toISOString(),
          updated_at: new Date().toISOString()
        })
        .eq('id', metadata?.order_id || order_id)
        .select()
        .single();
      
      if (orderError) {
        console.error('❌ Erreur mise à jour commande:', orderError);
      }
      
      if (order && order.customer_id) {
        const { data: customer } = await supabase
          .from('customers')
          .select('stats')
          .eq('id', order.customer_id)
          .single();
        
        if (customer) {
          const currentStats = customer.stats || { orders: 0, total_spent: 0 };
          
          await supabase.from('customers').update({
            stats: {
              orders: (currentStats.orders || 0) + 1,
              total_spent: (currentStats.total_spent || 0) + order.total_amount
            },
            updated_at: new Date().toISOString()
          }).eq('id', order.customer_id);
        }
      }
      
      if (order) {
        await supabase.from('shop_analytics').insert([{
          shop_id: order.shop_id,
          event_type: 'sale',
          amount: order.total_amount,
          metadata: { order_id: order.id }
        }]);
      }
      
      console.log('✅ Commande complétée');
      
    } else if (status === 'failed' || status === 'cancelled') {
      console.log('❌ Paiement échoué/annulé');
      
      await supabase
        .from('orders')
        .update({
          status: 'failed',
          payment_status: 'failed',
          updated_at: new Date().toISOString()
        })
        .eq('id', metadata?.order_id || order_id);
    }
    
    res.json({ received: true });
    
  } catch (error) {
    console.error('❌ Erreur webhook:', error);
    
    await supabase.from('error_logs').insert([{
      error_type: 'webhook_error',
      error_message: error.message,
      stack_trace: error.stack,
      webhook_payload: req.body?.toString(),
      ip_address: req.ip
    }]).catch(console.error);
    
    res.status(500).json({ error: 'Erreur traitement webhook' });
  }
});

app.get('/api/payment/status/:order_id', async (req, res) => {
  try {
    const { order_id } = req.params;
    
    const { data: order, error } = await supabase
      .from('orders')
      .select('id, status, payment_status, total_amount')
      .eq('id', order_id)
      .single();
    
    if (error || !order) {
      return res.status(404).json({
        success: false,
        error: 'Commande introuvable'
      });
    }
    
    res.json({
      success: true,
      order_id: order.id,
      status: order.status,
      payment_status: order.payment_status
    });
    
  } catch (error) {
    console.error('❌ Erreur vérification statut:', error);
    res.status(500).json({
      success: false,
      error: 'Erreur serveur'
    });
  }
});

// 404
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: 'Route non trouvée'
  });
});

// 🔥 GESTION ERREURS AMÉLIORÉE - avec gestion CORS
app.use((err, req, res, next) => {
  console.error('❌ Erreur non gérée:', err);
  
  // Gestion spécifique erreur CORS
  if (err.message === 'CORS_NOT_ALLOWED') {
    return res.status(403).json({
      success: false,
      error: 'CORS: Origine non autorisée',
      details: {
        origin: err.origin,
        message: 'Votre domaine n\'est pas dans la liste des origines autorisées',
        contact: 'Contactez l\'administrateur pour ajouter votre domaine'
      }
    });
  }
  
  res.status(err.status || 500).json({
    success: false,
    error: CONFIG.NODE_ENV === 'production' 
      ? 'Erreur serveur' 
      : err.message
  });
});

// =============================================
// DÉMARRAGE SERVEUR
// =============================================

const server = app.listen(CONFIG.PORT, () => {
  console.log('\n' + '='.repeat(60));
  console.log('🚀 KWELLY SECURE BACKEND DÉMARRÉ');
  console.log('='.repeat(60));
  console.log(`📡 Port: ${CONFIG.PORT}`);
  console.log(`🌍 Environnement: ${CONFIG.NODE_ENV}`);
  console.log(`🔐 CORS Origins autorisées:`);
  CONFIG.ALLOWED_ORIGINS.forEach(origin => {
    console.log(`   ✅ ${origin}`);
  });
  console.log(`💳 Lygos API: ${CONFIG.LYGOS_API_URL}`);
  console.log('='.repeat(60) + '\n');
});

process.on('SIGTERM', () => {
  console.log('🛑 SIGTERM reçu, arrêt gracieux...');
  server.close(() => {
    console.log('✅ Serveur arrêté');
    process.exit(0);
  });
});

process.on('SIGINT', () => {
  console.log('\n🛑 SIGINT reçu, arrêt gracieux...');
  server.close(() => {
    console.log('✅ Serveur arrêté');
    process.exit(0);
  });
});

module.exports = app;
