/**
 * ============================================================================
 * CONTROLADOR DE PRODUCTOS (SECURED) - NIST SP 800-218 (SSDF v1.1)
 * ============================================================================
 */

const db  = require('../db');
const Joi = require('joi'); 

// [SSDF PW.5.1 / CWE-20] Esquemas Joi para mitigar inyecciones de datos y ataques DoS por strings abusivos
const productSchema = Joi.object({
    nombre: Joi.string().trim().max(100).required(),
    descripcion: Joi.string().trim().max(500).allow('').default(''),
    precio: Joi.number().min(0).precision(2).required(),
    stock: Joi.number().integer().min(0).default(0),
    categoria: Joi.string().trim().max(50).allow('').default('Sin categoría'),
    activo: Joi.boolean().default(true)
});

const querySchema = Joi.object({
    categoria: Joi.string().trim().max(50),
    busqueda: Joi.string().trim().max(100) // Delimita longitud para proteger operaciones .includes() en CPU
});

/**
 * @route   GET /api/productos
 */
exports.getAll = (req, res) => {
    // [SSDF PW.5.1] Validación defensiva de parámetros query de URL
    const { error, value } = querySchema.validate(req.query);
    if (error) return res.status(400).json({ message: 'Parámetros de consulta inválidos' });

    let lista = db.getProducts();
    
    // [SSDF PW.1.1 / ASVS 4.1.1] Denegación por defecto: Forzar validación estricta de rol para ver ocultos
    if (!req.user || req.user.rol !== 'admin') {
        lista = lista.filter(p => p.activo);
    }

    const { categoria, busqueda } = value;
    if (categoria) lista = lista.filter(p => p.categoria === categoria);
    if (busqueda) {
        const queryLower = busqueda.toLowerCase();
        lista = lista.filter(p =>
            p.nombre.toLowerCase().includes(queryLower) ||
            p.descripcion?.toLowerCase().includes(queryLower)
        );
    }

    res.json({ productos: lista, total: lista.length });
};

/**
 * @route   GET /api/productos/:id
 */
exports.getById = (req, res) => {
    // [SSDF PW.5.1] Sanitización del parámetro dinámico de ruta (Previene Type Confusion)
    const productId = String(req.params.id).trim();
    
    const p = db.findProductById(productId);
    if (!p) return res.status(404).json({ message: 'Producto no encontrado' });
    res.json(p);
};

/**
 * @route   POST /api/productos
 * @note    CRÍTICO: Requiere el uso de middlewares de ruta 'verifyToken' e 'isAdminOrVendedor'
 */
exports.create = (req, res) => {
    // [SSDF PW.1.1] Control de contexto: Garantiza que la sesión inyectada exista previamente
    if (!req.user || !req.user.id) {
        return res.status(401).json({ message: 'Usuario no autorizado' });
    }

    const { error, value } = productSchema.validate(req.body);
    if (error) return res.status(400).json({ message: error.details[0].message });

    const p = db.addProduct({
        ...value,
        creadoPor: req.user.id // Trazabilidad e integridad: Asignación forzada desde el token, no desde el cliente
    });

    res.status(201).json({ message: 'Producto creado', producto: p });
};

/**
 * @route   PUT /api/productos/:id
 * @note    CRÍTICO: Requiere el uso de middlewares de ruta 'verifyToken' e 'isAdminOrVendedor'
 */
exports.update = (req, res) => {
    const productId = String(req.params.id).trim();

    const { error, value } = productSchema.validate(req.body);
    if (error) return res.status(400).json({ message: error.details[0].message });

    const p = db.updateProduct(productId, value);
    if (!p) return res.status(404).json({ message: 'Producto no encontrado' });
    
    res.json({ message: 'Producto actualizado', producto: p });
};

/**
 * @route   DELETE /api/productos/:id
 * @note    CRÍTICO: Requiere el uso de middlewares de ruta 'verifyToken' e 'isAdmin'
 */
exports.remove = (req, res) => {
    const productId = String(req.params.id).trim();

    // [SSDF PW.1.1 / ASVS 8.3.1] Borrado lógico: Mitiga la pérdida destructiva de datos y preserva registros de auditoría
    const p = db.updateProduct(productId, { activo: false });
    if (!p) return res.status(404).json({ message: 'Producto no encontrado' });
    
    res.json({ message: `Producto "${p.nombre}" desactivado` });
};