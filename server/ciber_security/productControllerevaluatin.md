1. Ausencia de Autorización y Falta de Privilegios Mínimos (Escritura Libre)
Problema: Los endpoints create, update y remove realizan operaciones críticas de alteración de inventario en la base de datos, pero ninguno de ellos valida el rol del usuario. Cualquier usuario autenticado (incluso un cliente con rol de usuario) podría crear, modificar el precio a $0 o desactivar todo el catálogo de productos.

SSDF Practice: Produce Well-Secured Software (PW) (Producir software bien asegurado con un mínimo de vulnerabilidades).

SSDF Task: PW.1.1: Seleccionar y seguir prácticas de codificación segura para la arquitectura y el diseño del software.

Notional Implementation Example / Reference: Restringir el acceso a funciones críticas y de modificación de estado basándose en el principio de menor privilegio. (References: OWASP ASVS 4.1.1, NIST SP 800-53 AC-6).

Indicación: Se debe requerir que las rutas que apunten a estas funciones estén interceptadas por un middleware de control de acceso basado en roles (RBAC) (ej. isAdminOrVendedor o isAdmin).

2. Validación de Entradas Insegura y Riesgo de DoS por Expresiones Regulares Indirectas
Problema: Los parámetros de consulta en getAll (req.query.busqueda) y los strings del cuerpo en create/update se procesan de forma nativa sin límites de longitud. Si un atacante envía un string gigantesco en el parámetro busqueda, la función .includes() o .toLowerCase() consumirá ciclos de CPU excesivos bloqueando el hilo único de Node.js. Adicionalmente, se aceptan tipos de datos mixtos que pueden romper la lógica.

SSDF Practice: Produce Well-Secured Software (PW).

SSDF Task: PW.5.1: Utilizar características de lenguajes, frameworks o librerías que promuevan la seguridad intrínseca del software.

Notional Implementation Example / Reference: Reemplazar validaciones manuales/propias de strings por frameworks de validación centralizados que limiten longitudes. (References: OWASP ASVS 5.1.1, CWE-20).

Indicación: Sustituir los condicionales manuales if (!nombre?.trim()) por un esquema de validación robusto con Joi para sanitizar tipos y delimitar tamaños de strings.