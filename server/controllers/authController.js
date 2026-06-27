/**
 * ============================================================================
 * CONTROLADOR DE AUTENTICACIÓN Y USUARIOS (SECURED) - NIST SP 800-218 (SSDF v1.1)
 * ============================================================================
 */

const bcrypt = require('bcrypt');
const jwt    = require('jsonwebtoken');
const db     = require('../db');
const Joi    = require('joi'); 

const ROLES = ['admin', 'vendedor', 'usuario'];

// [ SSDF PO.1.2 / ASVS 2.4.1] Fail-Fast: Bloquea el arranque si el secreto es débil (<32 chars)
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error('CRITICAL CONFIGURATION ERROR: JWT_SECRET ausente o muy débil (mínimo 32 caracteres).');
}

// [SSDF PW.1.1 / ASVS 4.1.1] Middleware RBAC obligatorio en rutas antes de funciones administrativas
exports.isAdmin = (req, res, next) => {
    if (!req.user || req.user.rol !== 'admin') {
        return res.status(403).json({ message: 'Acceso denegado: Se requieren privilegios de administrador.' });
    }
    next();
};

// [SSDF PW.5.1 / CWE-20] Esquemas Joi para mitigar inyecciones y ataques ReDoS (reemplaza regex manual)
const registerSchema = Joi.object({
    nombre: Joi.string().max(50).required(),
    email: Joi.string().email().max(100).required(),
    password: Joi.string().min(8).max(72).required() // Max 72 por límite de truncado de bcrypt
});

const loginSchema = Joi.object({
    email: Joi.string().email().max(100).required(),
    password: Joi.string().max(72).required()
});

/**
 * @route   POST /api/register
 */
exports.register = async (req, res) => {
    const { error, value } = registerSchema.validate(req.body);
    if (error) return res.status(400).json({ message: 'Datos de registro inválidos' });

    const { nombre, email, password } = value;

    if (db.findUserByEmail(email)) {
        return res.status(409).json({ message: 'El correo ya está registrado' });
    }

    const hashed = await bcrypt.hash(password, 12); // Costo 12 según ASVS 2.1.1
    const user   = db.addUser({ nombre, email, password: hashed, rol: 'usuario' }); // Rol restrictivo por defecto

    res.status(201).json({ message: 'Usuario registrado', id: user.id });
};

/**
 * @route   POST /api/login
 */
exports.login = async (req, res) => {
    const { error, value } = loginSchema.validate(req.body);
    if (error) return res.status(400).json({ message: 'Formato incorrecto' });

    const { email, password } = value;
    const MSG = 'Credenciales incorrectas';
    const user = db.findUserByEmail(email);

    // [SSDF PW.1.1 / CWE-208] Tiempo Constante: Evalúa exactamente un hash para evitar ataques de tiempo
    const dummyHash = '$2b$12$K8Xf9VzGfakehashpadding0000000000000000000000000000'; 
    const hashToCompare = user ? user.password : dummyHash;
    const valid = await bcrypt.compare(password, hashToCompare);

    if (!user || !valid) return res.status(401).json({ message: MSG });

    const token = jwt.sign(
        { id: user.id, rol: user.rol, nombre: user.nombre },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRES_IN || '2h' }
    );

    // [SSDF PW.1.1 / ASVS 3.4.1] Seguro por defecto: Atributo 'secure' activo salvo en 'development' local
    res.cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV !== 'development', 
        sameSite: 'strict',
        maxAge: 2 * 60 * 60 * 1000
    });

    res.json({ message: 'Bienvenido', rol: user.rol, nombre: user.nombre, token });
};

/**
 * @route   POST /api/logout
 */
exports.logout = (req, res) => {
    res.clearCookie('token');
    res.json({ message: 'Sesión cerrada' });
};

/**
 * @route   GET /api/me
 */
exports.me = (req, res) => {
    const user = db.findUserById(req.user.id);
    if (!user) return res.status(404).json({ message: 'Usuario no encontrado' });
    
    const { password: _, ...safe } = user; // Exclusión explícita del hash del password
    res.json(safe);
};

/**
 * @route   GET /api/users
 */
exports.getAllUsers = (req, res) => {
    const users = db.getUsers().map(({ password: _, ...u }) => u);
    res.json(users);
};

/**
 * @route   PUT /api/update-role
 */
exports.updateRole = (req, res) => {
    const { id, rol } = req.body;
    
    if (!id || !ROLES.includes(rol)) return res.status(400).json({ message: 'ID o rol inválido' });
        
    const user = db.updateUserRole(id, rol);
    if (!user) return res.status(404).json({ message: 'Usuario no encontrado' });
    
    res.json({ message: 'Rol actualizado', user: { id: user.id, rol: user.rol } });
};