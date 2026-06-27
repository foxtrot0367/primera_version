/**
 * ============================================================================
 * MIDDLEWARES DE ACCESO (SECURED) - NIST SP 800-218 (SSDF v1.1)
 * ============================================================================
 */

const jwt = require('jsonwebtoken');

// [SSDF PO.1.2 / ASVS 2.4.1] Fail-Fast: Asegura la existencia previa del secreto en memoria rápida
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error('CRITICAL CONFIGURATION ERROR: JWT_SECRET ausente o muy débil (mínimo 32 caracteres).');
}

/**
 * @middleware verifyToken
 * @desc Autenticación de firmas JWT
 */
function verifyToken(req, res, next) {
    const token = req.cookies?.token || req.headers['authorization']?.split(' ')[1];
    
    if (!token) {
        if (req.accepts('html')) return res.redirect('/login');
        return res.status(403).json({ message: 'Token requerido' });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        // [SSDF PW.1.1 / OWASP ASVS 3.2.1] Control de Errores: Captura fallos de integridad sin fugar stack-traces
        if (err) {
            if (req.accepts('html')) return res.redirect('/login');
            return res.status(401).json({ message: 'Token inválido o expirado' });
        }
        
        // [SSDF PW.1.1 / ASVS 4.1.1] Contexto Seguro: Almacena de manera inmutable la identidad sanitizada
        req.user = Object.freeze({
            id: decoded.id,
            rol: decoded.rol,
            nombre: decoded.nombre
        });
        
        next();
    });
}

/**
 * @middleware isAdmin
 * @desc Restricción RBAC estricta para rol Administrador
 */
function isAdmin(req, res, next) {
    // [SSDF PW.1.1 / AC-6 Mínimo Privilegio] Denegación por Defecto: Evalúa siempre contra lista blanca
    if (!req.user || req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Se requiere rol administrador' });
    }
    next();
}

/**
 * @middleware isAdminOrVendedor
 * @desc Restricción RBAC para múltiples roles autorizados
 */
function isAdminOrVendedor(req, res, next) {
    const ALLOWED_ROLES = ['admin', 'vendedor'];
    
    // [SSDF PW.1.1 / ASVS 4.1.1] Validación Defensiva: Valida contra constantes locales controladas no modificables externamente
    if (!req.user || !ALLOWED_ROLES.includes(req.user.rol)) {
        return res.status(403).json({ message: 'Se requiere rol administrador o vendedor' });
    }
    next();
}

module.exports = { verifyToken, isAdmin, isAdminOrVendedor };