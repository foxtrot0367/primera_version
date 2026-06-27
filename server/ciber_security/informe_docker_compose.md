1. Eliminación de Secretos y Contraseñas por Defecto en el Despliegue
Problema: El entorno de la aplicación expone JWT_SECRET: ${JWT_SECRET:-cambiar_este_secreto_en_produccion} y Grafana expone GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_PASSWORD:-admin123}. Si las variables no se definen externamente en producción, el sistema levantará con claves públicas conocidas, permitiendo comprometer todo el entorno de inmediato.

SSDF Practice: Produce Well-Secured Software (PW): Configurar el software para tener parámetros seguros por defecto.

SSDF Task: PW.1.1: Seleccionar y seguir prácticas de codificación e infraestructura seguras para mitigar debilidades comunes.

Notional Implementation Example / References: Example 2: Configurar la infraestructura de orquestación y contenedores para que falle o prohíba el inicio si los secretos criptográficos críticos contienen valores predeterminados o inseguros. (References: OWASP ASVS 2.4.1, NIST SP 800-53 SA-8).

2. Violación del Principio de Mínimo Privilegio (Ejecución como Usuario Root)
Problema: Ninguno de los servicios especifica la directiva user. Por defecto, Docker ejecuta los procesos dentro del contenedor como el usuario root del sistema operativo. Si un atacante logra comprometer la aplicación Node.js (por ejemplo, mediante una vulnerabilidad RCE), obtendrá privilegios raíz en el contenedor y potencialmente acceso al Host.

SSDF Practice: Produce Well-Secured Software (PW).

SSDF Task: PW.1.1: Asegurar el aislamiento de componentes y la reducción de privilegios operativos.

Notional Implementation Example / References: Example 1: Configurar el entorno de ejecución aplicando el principio de mínimo privilegio y restringiendo accesos a nivel de sistema de archivos. (References: NIST SP 800-53 AC-6, OWASP ASVS 1.4.1).

Indicación en el Código: Configurar la ejecución de contenedores con usuarios no privilegiados (user: "node" para la app o IDs numéricos específicos para herramientas de terceros como Prometheus/Grafana) y forzar el sistema de archivos de root como de solo lectura (read_only: true).
3. Exposición Innecesaria de Puertos Internos (Superficie de Ataque Ampliada)
Problema: Prometheus expone el puerto "9090:9090" al exterior (públicamente en la máquina host). Sin embargo, el único componente que requiere comunicarse con Prometheus es Grafana. Exponerlo permite a atacantes externos mapear la infraestructura y extraer datos internos de monitorización de la aplicación Node.js.

SSDF Practice: Produce Well-Secured Software (PW).

SSDF Task: PW.1.1: Minimizar la superficie de ataque expuesta de manera innecesaria.

Notional Implementation Example / References: Example 3: Limitar la conectividad de red entre contenedores cerrando puertos que no requieran tráfico externo directo y encapsulando el tráfico en redes aisladas. (References: NIST SP 800-53 SC-7).

Indicación en el Código: Eliminar la directiva ports del bloque de prometheus. Al estar ambos en hardening_net, Grafana puede consumir Prometheus de forma interna usando su nombre de servicio (http://prometheus:9090) sin exponerlo a Internet.

4. Falta de Restricciones contra Denegación de Servicio (DoS) en Servicios de Terceros
Problema: Mientras que el contenedor app cuenta con límites de CPU y memoria, los servicios de prometheus y grafana no tienen restricciones (deploy.resources.limits). Un ataque volumétrico de métricas o tableros concurrentes maliciosos podría agotar la memoria RAM de la máquina host, apagando la aplicación principal.

SSDF Practice: Produce Well-Secured Software (PW).

SSDF Task: PW.1.1: Mitigar vulnerabilidades de denegación de servicio a nivel operacional y de orquestación.

Notional Implementation Example / References: Example 1: Asignar cuotas estrictas de recursos de hardware computacional por cada microservicio del ecosistema. (References: NIST SP 800-53 SC-5 - Resource Availability).

Indicación en el Código: Replicar las políticas de límites de recursos para todos los contenedores adicionales instalados en el archivo YAML.
