// =============================================
// SOLUTION RAPIDE CORS - À mettre dans server.js
// =============================================

// 🔥 OPTION 1 : MODE PERMISSIF (autoriser TOUTES les origines)
// ⚠️ À utiliser TEMPORAIREMENT pour identifier le problème

const cors = require('cors');

// Configuration permissive (TEMPORAIRE)
app.use(cors({
  origin: true, // ✅ Autorise TOUTES les origines
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Accept', 'X-Requested-With']
}));

app.options('*', cors());


// =============================================
// 🔥 OPTION 2 : MODE DEBUG (identifier l'origine exacte)
// =============================================

app.use(cors({
  origin: (origin, callback) => {
    // Logger TOUTES les origines qui tentent de se connecter
    console.log('🔍 ORIGIN DÉTECTÉE:', origin || 'AUCUNE ORIGIN');
    console.log('📋 Headers:', {
      origin: origin,
      host: req?.headers?.host,
      referer: req?.headers?.referer
    });
    
    // Autoriser temporairement TOUT
    callback(null, true);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Accept', 'X-Requested-With']
}));


// =============================================
// 🔥 OPTION 3 : LISTE ÉTENDUE + WILDCARD
// =============================================

const allowedOrigins = [
  'http://localhost:5500',
  'http://localhost:8000',
  'http://localhost:3000',
  'http://127.0.0.1:5500',
  'http://127.0.0.1:8000',
  'https://kwelly.onrender.com',
  'https://odashop.netlify.app',
  'https://claude.site',
  'https://claude.ai',
  /\.netlify\.app$/, // ✅ Tous les sous-domaines Netlify
  /\.onrender\.com$/, // ✅ Tous les sous-domaines Render
  /localhost/i // ✅ Tous les localhost
];

app.use(cors({
  origin: (origin, callback) => {
    console.log('🔍 Tentative connexion depuis:', origin);
    
    // Pas d'origin = requête serveur-to-serveur (Postman, curl)
    if (!origin) {
      console.log('✅ Pas d\'origin - autorisé');
      return callback(null, true);
    }
    
    // Vérifier les strings exactes
    if (allowedOrigins.includes(origin)) {
      console.log('✅ Origin exacte autorisée');
      return callback(null, true);
    }
    
    // Vérifier les regex
    const isAllowed = allowedOrigins.some(allowed => {
      if (allowed instanceof RegExp) {
        return allowed.test(origin);
      }
      return false;
    });
    
    if (isAllowed) {
      console.log('✅ Origin matched par regex');
      return callback(null, true);
    }
    
    console.warn('❌ Origin refusée:', origin);
    console.log('📋 Origins autorisées:', allowedOrigins);
    callback(new Error('CORS non autorisé'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Accept', 'X-Requested-With']
}));


// =============================================
// 🔥 OPTION 4 : ULTRA-PERMISSIF (développement uniquement)
// =============================================

if (process.env.NODE_ENV === 'development') {
  // En développement, tout autoriser
  app.use(cors({
    origin: '*',
    credentials: false, // ⚠️ credentials ne marche pas avec origin: '*'
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'Accept']
  }));
} else {
  // En production, liste restrictive
  const productionOrigins = [
    'https://kwelly.onrender.com',
    'https://odashop.netlify.app'
  ];
  
  app.use(cors({
    origin: (origin, callback) => {
      if (!origin || productionOrigins.includes(origin)) {
        callback(null, true);
      } else {
        console.error('❌ Production - Origin refusée:', origin);
        callback(new Error('CORS non autorisé'));
      }
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'Accept']
  }));
}


// =============================================
// 🎯 RECOMMANDATION IMMÉDIATE
// =============================================

// Remplacez TOUTE votre section CORS dans server.js (après app.use(helmet))
// par OPTION 1 temporairement, puis vérifiez les logs pour voir quelle origin
// tente de se connecter, puis passez à OPTION 3 avec cette origin ajoutée
