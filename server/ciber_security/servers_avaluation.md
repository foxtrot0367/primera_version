1. Eliminación de Directivas CSP Laxas e Inyecciones de Estilo (XSS)
Problema: En la configuración de Helmet, el parámetro styleSrc permite 'unsafe-inline'. Esto anula parcialmente el propósito de usar un nonce, ya que un atacante que logre inyectar etiquetas o atributos de estilo (style="...") podrá ejecutar ataques de exfiltración de datos o inyecciones visuales (Phishing) sin necesidad de adivinar el nonce criptográfico.

SSDF Practice: Produce Well-Secured Software (PW): Producir software bien asegurado con un mínimo de vulnerabilidades de seguridad en sus lanzamientos.

SSDF Task: PW.1.1: Seleccionar y seguir prácticas de codificación e infraestructura seguras para mitigar debilidades comunes.

Notional Implementation Example / Reference: Configurar políticas de seguridad de contenido (CSP) restrictivas para mitigar vulnerabilidades de inyección del lado del cliente como Cross-Site Scripting (XSS). (References: OWASP ASVS 14.4.1).

2. Exposición Pública del Endpoint de Métricas de Infraestructura
Problema: La ruta app.get('/metrics', metricsHandler) está expuesta de manera pública a todo Internet. Aunque se use antes de las limitaciones de tasa (rate limiters), cualquier actor malicioso o bot automatizado puede recolectar información sensible sobre el consumo de memoria, CPU, endpoints más visitados y estados internos de la aplicación.

SSDF Practice: Produce Well-Secured Software (PW).

SSDF Task: PW.1.1: Minimizar la superficie de ataque expuesta mediante la segregación y el aislamiento de componentes administrativos.

Notional Implementation Example / Reference: Implementar controles para garantizar que las interfaces y APIs de gestión técnica u operativa no estén expuestas a usuarios no autorizados o redes externas. (References: NIST SP 800-53 AC-6, OWASP ASVS 4.1.1).

Indicación en el Código: Se debe restringir el acceso a este endpoint para que solo sea consumido localmente por el contenedor de Prometheus (127.0.0.1 o IPs de la red interna definida en docker) o protegerlo con un middleware de autenticación específico:

3. Falta de Restricciones contra Denegación de Servicio (DoS) en Formularios
Problema: El código cuenta con una limitación estricta de tamaño para payloads JSON mediante express.json({ limit: '10kb' }). Sin embargo, la línea posterior app.use(express.urlencoded({ extended: false })) no posee ningún límite de tamaño por defecto. Un atacante puede enviar una petición POST simulando un formulario tradicional (application/x-www-form-urlencoded) con varios megabytes de texto malicioso, logrando saturar la memoria y colapsar el hilo único de Node.js (Event Loop).

SSDF Practice: Produce Well-Secured Software (PW).

SSDF Task: PW.5.1: Utilizar características de lenguajes, frameworks o herramientas que promuevan la seguridad intrínseca del software de manera automática (Protección contra agotamiento de recursos).

Notional Implementation Example / Reference: Restringir y validar el tamaño máximo de las estructuras de datos de entrada permitidas por la aplicación para evitar ataques de Denegación de Servicio (DoS). (References: OWASP ASVS 5.1.1, NIST SP 800-53 SC-5).

4. Fuga de Información Técnica e Identificación de Componentes (Fingerprinting)
Problema: Aunque se utiliza helmet(), el código omite configurar explícitamente el bloqueo o limpieza de cabeceras personalizadas que identifican el ecosistema tecnológico, y el mensaje de arranque del servidor expone deliberadamente la URL interna y el estado del entorno en consolas de auditoría sin sanitizar (http://localhost:${PORT}).

SSDF Practice: Produce Well-Secured Software (PW).

SSDF Task: PW.1.1: Establecer configuraciones predeterminadas seguras para limitar la recolección de huellas por parte de atacantes (Fingerprinting).

Notional Implementation Example / Reference: Deshabilitar o modificar las cabeceras HTTP por defecto (como X-Powered-By) y asegurar que los logs operativos no divulguen topologías internas. (References: OWASP ASVS 14.3.1).

Indicación en el Código: Asegurar la inclusión de la directiva de remoción dentro de Helmet (hidePoweredBy: true) y limpiar la salida de los logs de inicialización para evitar registrar URLs planas que puedan ser interceptadas en sistemas centralizados de bitácoras.

Tareas de Endurecimiento Organizacional del Ciclo de Vida (SSDF CI/CD)
Para garantizar que la configuración global de Express permanezca segura ante cambios futuros de otros desarrolladores, se deben implementar las siguientes tareas automatizadas:

PW.7.1 (Análisis Estático de Seguridad - SAST): Integrar herramientas como eslint-plugin-security o Semgrep en el pipeline de Git para que bloqueen de forma automatizada cualquier Pull Request donde se intente reintroducir la directiva 'unsafe-inline' en la configuración CSP de Helmet.

PW.4.4 (Análisis de Composición de Software - SCA): Automatizar el escaneo diario de dependencias (npm audit o Snyk) sobre los paquetes críticos utilizados en este archivo (express, helmet, cookie-parser) para detectar vulnerabilidades de seguridad conocidas antes de compilar la imagen de producción.
