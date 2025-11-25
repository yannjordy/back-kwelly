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
  
  // Supabase (Service Role pour backend)
  SUPABASE_URL: process.env.SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY, // ⚠️ Jamais exposé au client
  
  // Lygos Payment API
  LYGOS_API_URL: process.env.LYGOS_API_URL || 'https://api.lygos.cm',
  LYGOS_API_KEY: process.env.LYGOS_API_KEY, // 🔐 Secret
  LYGOS_WEBHOOK_SECRET: process.env.LYGOS_WEBHOOK_SECRET, // 🔐 Pour vérifier webhooks
  
  // Sécurité
  ALLOWED_ORIGINS: process.env.ALLOWED_ORIGINS?.split(',') || ['http://localhost:8000'],
  RATE_LIMIT_WINDOW: 15 * 60 * 1000, // 15 minutes
  RATE_LIMIT_MAX: 100, // requêtes max par fenêtre
  
  // Timeouts
  PAYMENT_TIMEOUT: 30000,
  DB_TIMEOUT: 10000
};

// Vérification variables obligatoires
const requiredEnvVars = [
const requiredEnvVars = [
  'https://tdkuclefcepzlmoojslh.supabase.co',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InRka3VjbGVmY2Vwemxtb29qc2xoIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NjE2NDc0MjgsImV4cCI6MjA3NzIyMzQyOH0.O2GDaUgospx0_rraJNBGmBLnVcOV16e1340sjGUZyk8',
  'lygosapp-d7f826be-c66e-495b-afa9-d7d9e3643eee',
  'https://api.lygosapp.com/v1/'
];

requiredEnvVars.forEach(varName => {
  if (!process.env[varName]) {
    console.error(`❌ Variable d'environnement manquante: ${varName}`);
    process.exit(1);
  }
});

// Init Supabase avec Service Role (accès complet backend)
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

// Helmet: Headers de sécurité HTTP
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

// CORS configuré strictement
app.use(cors({
  origin: (origin, callback) => {
    if (!origin || CONFIG.ALLOWED_ORIGINS.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('CORS non autorisé'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// Parse JSON avec limite de taille
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// Rate Limiting global
const limiter = rateLimit({
  windowMs: CONFIG.RATE_LIMIT_WINDOW,
  max: CONFIG.RATE_LIMIT_MAX,
  message: { error: 'Trop de requêtes, réessayez plus tard' },
  standardHeaders: true,
  legacyHeaders: false
});
app.use(limiter);

// Rate Limiting strict pour paiements
const paymentLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 5, // 5 paiements max par minute
  skipSuccessfulRequests: false,
  message: { error: 'Limite de paiements atteinte' }
});

// Logging sécurisé (sans données sensibles)
app.use((req, res, next) => {
  const timestamp = new Date().toISOString();
  const sanitizedBody = { ...req.body };
  
  // Masquer données sensibles dans logs
  ['customer_email', 'customer_phone', 'api_key'].forEach(field => {
    if (sanitizedBody[field]) {
      sanitizedBody[field] = '***REDACTED***';
    }
  });
  
  console.log(`[${timestamp}] ${req.method} ${req.path}`, {
    ip: req.ip,
    body: sanitizedBody
  });
  
  next();
});

// =============================================
// UTILITAIRES
// =============================================

// Génération d'ID unique sécurisé
function generateSecureId(prefix = 'TXN') {
  const timestamp = Date.now();
  const random = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `${prefix}-${timestamp}-${random}`;
}

// Hash HMAC pour vérification webhooks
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

// Validation montant (empêche montants négatifs/invalides)
function validateAmount(amount) {
  const num = parseFloat(amount);
  return !isNaN(num) && num > 0 && num < 10000000; // Max 10M FCFA
}

// Validation email
function validateEmail(email) {
  const regex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return regex.test(email);
}

// Validation téléphone
function validatePhone(phone) {
  const cleaned = phone.replace(/\s+/g, '');
  return /^\+\d{10,15}$/.test(cleaned);
}

// Sanitization basique
function sanitizeString(str, maxLength = 200) {
  if (typeof str !== 'string') return '';
  return str.trim().slice(0, maxLength).replace(/[<>]/g, '');
}

// =============================================
// ROUTES
// =============================================

// Health Check
app.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    version: '1.0.0',
    environment: CONFIG.NODE_ENV
  });
});

// =============================================
// INITIALISATION PAIEMENT (Endpoint Principal)
// =============================================

app.post('/api/payment/initialize', paymentLimiter, async (req, res) => {
  const transactionId = generateSecureId('TXN');
  
  try {
    console.log(`\n🔐 [${transactionId}] Initialisation paiement`);
    
    // 1️⃣ VALIDATION DES DONNÉES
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
    
    // Validation obligatoire
    if (!order_id || !amount || !customer_email || !customer_phone) {
      console.error(`❌ [${transactionId}] Données manquantes`);
      return res.status(400).json({
        success: false,
        error: 'Données manquantes ou invalides'
      });
    }
    
    // Validation montant
    if (!validateAmount(amount)) {
      console.error(`❌ [${transactionId}] Montant invalide: ${amount}`);
      return res.status(400).json({
        success: false,
        error: 'Montant invalide'
      });
    }
    
    // Validation email
    if (!validateEmail(customer_email)) {
      console.error(`❌ [${transactionId}] Email invalide`);
      return res.status(400).json({
        success: false,
        error: 'Email invalide'
      });
    }
    
    // Validation téléphone
    if (!validatePhone(customer_phone)) {
      console.error(`❌ [${transactionId}] Téléphone invalide`);
      return res.status(400).json({
        success: false,
        error: 'Téléphone invalide'
      });
    }
    
    // 2️⃣ VÉRIFICATION COMMANDE DANS DB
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
    
    // Vérification statut (empêche double paiement)
    if (order.status === 'completed') {
      console.warn(`⚠️ [${transactionId}] Commande déjà payée`);
      return res.status(400).json({
        success: false,
        error: 'Commande déjà payée'
      });
    }
    
    // Vérification montant (sécurité critique)
    if (Math.abs(order.total_amount - amount) > 0.01) {
      console.error(`❌ [${transactionId}] Montant incorrect:`, {
        expected: order.total_amount,
        received: amount
      });
      
      // Log tentative de fraude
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
    
    // 3️⃣ APPEL API LYGOS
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
    
    // 4️⃣ ENREGISTREMENT TRANSACTION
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
      // Continue quand même (transaction Lygos créée)
    }
    
    // 5️⃣ MISE À JOUR COMMANDE
    await supabase
      .from('orders')
      .update({
        status: 'payment_pending',
        payment_transaction_id: transactionId,
        updated_at: new Date().toISOString()
      })
      .eq('id', order_id);
    
    console.log(`✅ [${transactionId}] Paiement initialisé avec succès`);
    
    // 6️⃣ RÉPONSE CLIENT
    res.json({
      success: true,
      transaction_id: transactionId,
      payment_url: lygosData.payment_url || lygosData.checkout_url,
      message: 'Paiement initialisé'
    });
    
  } catch (error) {
    console.error(`❌ [${transactionId}] Erreur fatale:`, error);
    
    // Log erreur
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

// =============================================
// WEBHOOK LYGOS (Confirmation Paiement)
// =============================================

app.post('/api/payment/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  try {
    console.log('\n🔔 Webhook Lygos reçu');
    
    // 1️⃣ VÉRIFICATION SIGNATURE
    const signature = req.headers['x-lygos-signature'] || req.headers['x-webhook-signature'];
    
    if (!signature) {
      console.error('❌ Webhook sans signature');
      return res.status(401).json({ error: 'Signature manquante' });
    }
    
    const payload = JSON.parse(req.body.toString());
    
    if (!verifyWebhookSignature(payload, signature)) {
      console.error('❌ Signature webhook invalide');
      
      // Log tentative de fraude
      await supabase.from('security_logs').insert([{
        event_type: 'invalid_webhook_signature',
        payload: payload,
        signature: signature,
        ip_address: req.ip
      }]);
      
      return res.status(401).json({ error: 'Signature invalide' });
    }
    
    console.log('✅ Signature vérifiée');
    
    // 2️⃣ TRAITEMENT SELON STATUT
    const {
      transaction_id,
      status,
      order_id,
      amount,
      metadata
    } = payload;
    
    console.log(`📦 Webhook pour transaction ${transaction_id}:`, status);
    
    // Mise à jour transaction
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
    
    // Traitement selon statut
    if (status === 'success' || status === 'completed') {
      console.log('✅ Paiement confirmé');
      
      // Mise à jour commande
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
      
      // Mise à jour stats client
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
      
      // Mise à jour analytics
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
    
    // Réponse rapide à Lygos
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

// =============================================
// VÉRIFICATION STATUT PAIEMENT
// =============================================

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

// =============================================
// GESTION ERREURS
// =============================================

// 404
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: 'Route non trouvée'
  });
});

// Erreurs globales
app.use((err, req, res, next) => {
  console.error('❌ Erreur non gérée:', err);
  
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
  console.log(`🔐 CORS: ${CONFIG.ALLOWED_ORIGINS.join(', ')}`);
  console.log(`💳 Lygos API: ${CONFIG.LYGOS_API_URL}`);
  console.log('='.repeat(60) + '\n');
});

// Graceful shutdown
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
