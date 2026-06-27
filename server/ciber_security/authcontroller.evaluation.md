// AControl de Acceso Absoluto y Restricción de Roles
1. Manejo del Rol por Defecto y Falta de Autorización (Privilegios Mínimos)
2. Problema: En exports.register, el rol se asigna directamente como 'usuario' mediante código duro, pero el endpoint exports.updateRole permite actualizar cualquier rol (admin, vendedor) sin validar quién está haciendo la solicitud (cualquiera puede consumirlo si no hay un middleware de autenticación y autorización previo).
3. Qué mejorar: El endpoint updateRole no valida quién realiza la solicitud, permitiendo escalada de privilegios. Se debe añadir una capa intermedia (middleware) para restringir el acceso solo a administradores.
4. 1: Implementar mecanismos robustos de control de acceso basados en roles (RBAC) para proteger las funciones críticas de administración del sistema.
5. References: OWASP ASVS 4.1.1, NIST SP 800-53 AC-6 (Mínimo Privilegio).

// B Consistencia en Tiempos de Respuesta (Mitigación Completa de Ataques de Tiempo)
1. Qué mejorar: Eliminar la estructura condicional asimétrica en login. Se debe asegurar que la aplicación tarde exactamente el mismo tiempo en responder, independientemente de si el correo existe o no en la base de datos, evitando la enumeración de usuarios.
2. SSDF Practice: Produce Well-Secured Software (PW)
3. Notional Implementation Example: Example 3: Utilizar funciones de comparación criptográfica homogéneas para evitar fugas de información por canales laterales (side-channel leaks).
4. References: OWASP ASVS 2.1.9, CWE-208 (Timing Attack).

// CValidación y Saneamiento de Entradas Profesional (Prevención de ReDoS)
1. Qué mejorar: Sustituir la expresión regular manual de correo (isValidEmail), la cual puede ser propensa a Denegación de Servicio (ReDoS) ante entradas masivas maliciosas, y adoptar una librería de validación robusta y mantenida que además limite el tamaño máximo de los textos.
2. SSDF Practice: Produce Well-Secured Software (PW)
3. Notional Implementation Example: Example 1: Utilizar funciones y librerías de sanitización y validación de APIs ampliamente probadas en lugar de implementaciones propias.
4. References: OWASP ASVS 5.1.1, CWE-20 (Improper Input Validation).

//C Configuración Segura por Defecto de Cookies
1. Qué mejorar: Cambiar la lógica de la directiva secure en las cookies. No dependas de que la variable NODE_ENV sea obligatoriamente estricta en producción; el sistema debe asumir que el entorno requiere cifrado HTTPS por defecto a menos que se indique lo contrario en desarrollo local.
2. SSDF Practice: Produce Well-Secured Software (PW)
3. Notional Implementation Example: Example 2: Configurar los parámetros de sesión para que el transporte seguro se aplique de manera automática y restrictiva.
4. References: OWASP ASVS 3.4.1, CWE-614.
//D Validación Temprana de Secretos Criptográficos
1. Qué mejorar: El código asume que process.env.JWT_SECRET siempre existe y es seguro. Se debe implementar una verificación que impida arrancar la aplicación si los secretos no cumplen con la longitud y entropía requeridas.
2. SSDF Practice: Prepare the Organization (PO)
3. Notional Implementation Example: Example 1: Crear validaciones previas al despliegue que fuercen la presencia de llaves criptográficas fuertes.
4. References: OWASP ASVS 2.4.1, NIST SP 800-53 SA-8.

