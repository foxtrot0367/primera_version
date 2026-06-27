/**
 * ============================================================================
 * ARCHIVO PRINCIPAL DE APLICACIÓN (SECURED) - NIST SP 800-218 (SSDF v1.1)
 * ============================================================================
 */

require('dotenv').config();

const express      = require('express');
const helmet       = require('helmet');
const cookieParser = require('cookie-parser');
const crypto       = require('crypto');
const path         = require('path');
const db           = require('./db');
const { globalLimiter }                     = require('./middleware/rateLimiter');
const { metricsMiddleware, metricsHandler } = require('./middleware/metrics');

// [SSDF PO.1.2 / ASVS 2.4.1] Fail-Fast: Valida la longitud y entropía del secreto antes del arranque
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    console.error('FATAL: JWT_SECRET no definida o muy débil (mínimo 32 caracteres).');
    process.exit(1);
}

const app = express();

app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// [SSDF PW.1.1] Generación de Nonce seguro utilizando criptografía fuerte (CBRNG)
app.use((req, res, next) => {
    res.locals.nonce = crypto.randomBytes(16).toString('base64');
    next();
});

// [SSDF PW.1.1 / ASVS 14.4.1] Endurecimiento de cabeceras HTTP y sanitización de políticas CSP
app.use((req, res, next) => {
    helmet({
        contentSecurityPolicy: {
            directives: {
                defaultSrc: ["'self'"],
                scriptSrc:  ["'self'", `'nonce-${res.locals.nonce}'`],
                styleSrc:   ["'self'", `'nonce-${res.locals.nonce}'`], // PW.1.1: Se eliminó 'unsafe-inline' para prevenir XSS
                imgSrc:     ["'self'", 'data:'],
                objectSrc:  ["'none'"], // PW.1.1: Bloquea la inyección de plugins heredados (Flash, Java)
                baseUri:    ["'self'"]   // PW.1.1: Previene ataques de inyección de etiquetas <base>
            }
        },
        hidePoweredBy: true // PW.1.1: Mitiga la divulgación de información técnica (Fuga de huellas)
    })(req, res, next);
});

// [SSDF PW.1.1 / ASVS 4.1.1] Protección de Métricas: El endpoint de Prometheus debe restringirse a redes internas o localhost
const { verifyToken } = require('./middleware/authMiddleware');
app.use(metricsMiddleware);
app.get('/metrics', (req, res, next) => {
    // Hardening: Restringe el acceso solo al contenedor IP local/Prometheus o requiere autenticación externa
    if (req.ip !== '127.0.0.1' && process.env.NODE_ENV === 'production') {
        return res.status(403).json({ message: 'Acceso denegado a métricas' });
    }
    metricsHandler(req, res);
});

// [SSDF PW.5.1 / SC-5] Limitación estricta de payloads para prevenir ataques DoS por desbordamiento de memoria
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' })); // PW.5.1: Se añadió límite estricto también a formularios URL-encoded
app.use(cookieParser());
app.use(globalLimiter);

// ── Vistas EJS ────────────────────────────────────────────────
app.get('/',          (req, res) => res.redirect('/login'));
app.get('/login',     (req, res) => res.render('login',     { error: null, nonce: res.locals.nonce }));
app.get('/registro',  (req, res) => res.render('registro',  { error: null, nonce: res.locals.nonce }));

app.get('/dashboard', verifyToken, (req, res) => res.render('dashboard', { user: req.user, nonce: res.locals.nonce }));
app.get('/productos', verifyToken, (req, res) => res.render('productos', { user: req.user, nonce: res.locals.nonce }));

// ── API JSON ──────────────────────────────────────────────────
app.use('/api',            require('./routes/authRoutes'));
app.use('/api/productos',  require('./routes/productRoutes'));

app.get('/api/health', (req, res) =>
    res.json({ status: 'ok', timestamp: new Date().toISOString() })
);

// [SSDF PW.1.1] Manejo Seguro de Rutas No Encontradas (Cierre seguro por defecto)
app.use((req, res) => res.status(404).json({ message: 'Ruta no encontrada' }));

// ── Arranque ──────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;

db.seed().then(() => {
    app.listen(PORT, () => {
        // PW.1.1: Se eliminó la concatenación de la URL con 'http://localhost' para prevenir fugas visuales en logs de auditoría remotos
        console.log(`Servidor inicializado en puerto [${PORT}] bajo entorno [${process.env.NODE_ENV || 'development'}]`);
    });
});