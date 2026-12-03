# FD02 · Informe de Visión

> Versión en Markdown del documento `FD02-EPIS-Informe Vision.docx` (el Word es la versión oficial, con portada, índice e imágenes).

![Imagen 1](media/md/fd02-imagen-1.png)

**UNIVERSIDAD PRIVADA DE TACNA**

**FACULTAD DE INGENIERÍA**

**Escuela Profesional de Ingeniería de Sistemas**

**SAST Studio: Analizador Estático de Seguridad Didáctico y Autoalojado**

Curso: CALIDAD Y PRUEBAS DE SOFTWARE (SI-784)

Docente: Mg. Ing. Patrick José Cuadros Quiroga

Integrante:

**Serrano Ibañez, Nestor Juice Yomar**		**2022075747**

**Tacna - Perú**

**2026**

| CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES |
|---|---|---|---|---|---|
| Versión | Hecha por | Revisada por | Aprobada por | Fecha | Motivo |
| 1.0 | SINJ | SINJ | SINJ | 14/11/2026 | Versión Original |

SAST Studio: Analizador Estático de Seguridad Didáctico y Autoalojado

Documento de Visión

Versión 1.0

| CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES | CONTROL DE VERSIONES |
|---|---|---|---|---|---|
| Versión | Hecha por | Revisada por | Aprobada por | Fecha | Motivo |
| 1.0 | SINJ | SINJ | SINJ | 14/11/2026 | Versión Original |

**ÍNDICE****GENERAL**

## Introducción

Los cursos de programación y de seguridad de software necesitan que los estudiantes aprendan a reconocer y, sobre todo, a corregir vulnerabilidades como la inyección SQL, la inyección de comandos o el uso de criptografía débil. Las herramientas de análisis estático de seguridad (SAST) disponibles, como Bandit, Semgrep, SonarQube o CodeQL, están pensadas para equipos de seguridad: informan con mensajes breves, no explican cómo corregir el fallo y, en su versión en la nube, obligan a subir el código a servicios de terceros. Además, ninguna de ellas permite a un docente ver de forma sencilla si un estudiante corrige sus fallos de un trabajo al siguiente.

El presente Documento de Visión establece los requisitos de alto nivel, los interesados, las capacidades y las restricciones de SAST Studio, una aplicación web y de línea de comandos, autoalojada con Docker y PostgreSQL, que analiza código fuente en busca de vulnerabilidades (OWASP Top 10 / CWE), explica cada hallazgo y cómo corregirlo, y mide el progreso entre escaneos. El proyecto parte de una versión 0.1 frágil y la refactoriza con criterios de calidad (ISO/IEC 25010) y de seguridad (OWASP ASVS 5.0 nivel 2) dentro del curso Calidad y Pruebas de Software.

### Propósito

El propósito de este documento es definir la visión de SAST Studio: qué problema resuelve, para quién, qué capacidades ofrece y qué límites tiene. Sirve de referencia común para el equipo de desarrollo, el docente del curso y los futuros usuarios, y es la base de la que se derivan la especificación de requisitos (FD03), la arquitectura (FD04) y el informe final (FD05). Define los límites del producto, los actores, las capacidades técnicas y los criterios de calidad que guían su ciclo de vida.

### Alcance

SAST Studio abarca el ciclo completo de un análisis de seguridad con fines didácticos, organizado en 15 requerimientos funcionales, uno por pantalla, con los mismos números y nombres del SRS (FD03) y del SAD (FD04). El Visitante conoce la herramienta en la portada y en las lecciones públicas e inicia sesión con Google; el Usuario del Sistema entrega su código (pegado, en un ZIP o como repositorio público de GitHub), revisa los hallazgos explicados, deja su revisión, descarga el informe, compara el resultado con el escaneo anterior y practica con retos de corrección; el Administrador consulta el uso del producto.

En Alcance (In-Scope):

Sitio público (P1): Consultar la portada (RF-02) y, dentro de ella, Consultar las lecciones (RF-03): las 22 lecciones de seguridad con su explicación, la forma de corregir cada vulnerabilidad y un ejemplo vulnerable y otro corregido, sin necesidad de una cuenta.

Acceso (P2): Iniciar sesión (RF-01) con [Continuar con Google]; la primera vez el sistema crea el usuario con el nombre y el correo de Google, y el cierre de sesión se hace desde el menú de cuenta o desde "Ajustes".

Proyectos (P3): Gestionar proyectos (RF-04), Consultar el detalle del proyecto (RF-05), Registrar un escaneo (RF-06), Consultar los resultados del escaneo (RF-07), Comparar escaneos (RF-08) y Gestionar el hallazgo (RF-09).

Retos (P4): Consultar los retos de corrección (RF-11) y Resolver un reto de corrección (RF-12), con los ocho retos de código vulnerable (inyección SQL, inyección de comandos, path traversal, XSS, contraseñas con MD5, secreto en el código, eval y pickle), pistas y la comprobación de que el fallo desapareció sin que aparezcan otros.

Reglas (P5): Consultar el catálogo de reglas (RF-10) con las 22 reglas, su CWE, su categoría OWASP y su explicación.

Administración (P6): Consultar el uso del producto (RF-13), solo para el Administrador.

Cuenta y sistema (P7): Consultar los ajustes (RF-14) y Consultar la información del sistema (RF-15).

Componentes sin pantalla (no son requerimientos funcionales; el SAD los describe como componentes y en los RNF): el worker que procesa la cola de escaneos en segundo plano y recupera los interrumpidos, la purga de fragmentos antiguos, la línea de comandos python -m sast para CI/CD, la extensión de VS Code, la supresión justificada desde el propio código y el benchmark reproducible frente a Bandit y Semgrep CE.

Fuera de Alcance (Out-of-Scope):

Análisis de taint entre archivos: el seguimiento del dato es entre funciones, pero dentro de cada archivo; fuera de Python solo hay reglas heurísticas de confianza baja.

Ejecución del código analizado, análisis dinámico (DAST) o pruebas de penetración: el código solo se lee como texto.

Análisis de dependencias de terceros (SCA) y búsqueda de CVE en librerías.

Repositorios privados de GitHub y gestión académica de cursos o notas: no hay roles por curso; además del Usuario del Sistema solo existe el Administrador, que consulta el uso del producto, y cada usuario solo accede a sus propios proyectos.

Uso como escáner de producción o herramienta de cumplimiento normativo (PCI DSS, ISO 27001), y corrección automática del código: SAST Studio explica cómo corregir, pero la corrección la hace la persona.

### Definiciones, Siglas y Abreviaturas

Para entender el sistema, es necesario definir estos términos clave:

SAST (Static Application Security Testing): análisis de seguridad que examina el código fuente sin ejecutarlo para encontrar patrones vulnerables.

OWASP (Open Worldwide Application Security Project): fundación que publica el OWASP Top 10 (las diez categorías de riesgo más críticas en aplicaciones web, edición 2021), el estándar ASVS y el OWASP Benchmark.

ASVS (Application Security Verification Standard): estándar de OWASP con requisitos de seguridad verificables por niveles; SAST Studio toma como objetivo la versión 5.0, nivel 2.

CWE (Common Weakness Enumeration): catálogo de tipos de debilidades de software mantenido por MITRE (por ejemplo, CWE-89 inyección SQL); cada regla de SAST Studio indica sus CWE.

SARIF (Static Analysis Results Interchange Format): formato estándar de OASIS, versión 2.1.0, para intercambiar resultados de análisis estático; lo leen GitHub Code Scanning y DefectDojo.

OIDC (OpenID Connect): capa de identidad sobre OAuth 2.0 que permite iniciar sesión con un proveedor externo, como Google, y obtener un id_token firmado.

PKCE (Proof Key for Code Exchange): extensión de OAuth definida en el RFC 7636 que impide que un código de autorización interceptado pueda canjearse por un token.

CSRF (Cross-Site Request Forgery): ataque que hace que el navegador de un usuario autenticado envíe peticiones no deseadas; se evita con un token CSRF y la comprobación del origen.

Análisis de taint: técnica que sigue un dato no confiable desde una fuente (por ejemplo, request.args) hasta un sink peligroso (una consulta SQL, un comando del sistema), salvo que pase por un sanitizador.

AST (Abstract Syntax Tree): árbol sintáctico del programa; las reglas de Python lo recorren en lugar de buscar texto.

Hallazgo, issue y ocurrencia: un hallazgo es cada aviso de una regla; el issue es el problema persistente de un proyecto y la ocurrencia es su aparición en un escaneo concreto.

Huella (fingerprint) sastfp/v1: identificador estable de un issue calculado con la regla, la ruta y el contenido normalizado, sin número de línea, para que mover el código no cree un issue nuevo.

Clasificación (triage): decisión de una persona sobre un issue: confirmado, falso positivo, riesgo aceptado o no se corregirá; mientras nadie decide, el issue queda «sin revisar».

MTTR (Mean/Median Time To Remediate): tiempo que tarda en corregirse un hallazgo; SAST Studio muestra la mediana.

KLOC: mil líneas de código; la densidad de hallazgos se expresa por cada KLOC.

CI/CD (Integración y Entrega Continuas): práctica de compilar, probar y desplegar automáticamente en cada cambio; SAST Studio se integra mediante su CLI y el formato SARIF.

Worker y reaper: el worker es el proceso que ejecuta los escaneos en segundo plano; el reaper devuelve a la cola los escaneos de un worker que dejó de enviar latido.

Índice de Youden: métrica del OWASP Benchmark, igual a la tasa de verdaderos positivos menos la tasa de falsos positivos; 0 indica que la herramienta no distingue lo vulnerable de lo seguro y +100 es perfecto.

Autoalojado (self-hosted): instalado en un servidor propio, de modo que el código analizado no sale de la organización.

### Referencias

Las normas, estándares y especificaciones técnicas en los que se basa este documento se citan en estilo APA 7.ª edición:

OWASP Foundation. (2021). OWASP Top 10:2021. https://owasp.org/Top10/

MITRE Corporation. (s. f.). Common Weakness Enumeration (CWE). https://cwe.mitre.org/

OWASP Foundation. (2025). OWASP Application Security Verification Standard (ASVS) 5.0.0. https://owasp.org/www-project-application-security-verification-standard/

OASIS. (2020). Static Analysis Results Interchange Format (SARIF) Version 2.1.0. OASIS Standard. https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html

International Organization for Standardization. (2023). ISO/IEC 25010:2023. Systems and software engineering - Systems and software Quality Requirements and Evaluation (SQuaRE) - Product quality model. ISO.

Sakimura, N., Bradley, J., & Agarwal, N. (2015). Proof Key for Code Exchange by OAuth Public Clients (RFC 7636). Internet Engineering Task Force. https://www.rfc-editor.org/rfc/rfc7636

Sakimura, N., Bradley, J., Jones, M., de Medeiros, B., & Mortimore, C. (2014). OpenID Connect Core 1.0. OpenID Foundation. https://openid.net/specs/openid-connect-core-1_0.html

OWASP Foundation. (s. f.). OWASP Benchmark for Python. https://github.com/OWASP-Benchmark/BenchmarkPython

### Visión General

Este documento de visión se organiza en secciones para detallar la estructura, justificación y características de SAST Studio.

Sección 1: Introducción: Presenta el propósito, el alcance, las definiciones y las referencias del documento.

Sección 2: Posicionamiento: Describe la oportunidad frente a las herramientas SAST existentes y delimita el problema que se resuelve.

Sección 3: Descripción de los interesados y usuarios: Detalla los interesados, los tres actores del sistema (Visitante, Usuario del Sistema y Administrador) y sus necesidades.

Sección 4: Vista General del Producto: Presenta la perspectiva general, el resumen de capacidades por requerimiento funcional, las suposiciones, las dependencias, los costos y el licenciamiento.

Sección 5: Características del producto: Agrupa los requerimientos funcionales RF-01 a RF-15, uno por pantalla, en los siete paquetes del SRS.

Secciones 6 a 9: Definen las restricciones del producto, los rangos de calidad (RNF por ISO/IEC 25010), la priorización de requisitos con MoSCoW y los estándares legales, de comunicación, de plataforma, de calidad y de seguridad.

## Posicionamiento

### Oportunidad de negocio

El mercado gratuito de herramientas SAST ya está ocupado en la capa de detección: Bandit analiza Python con reglas sobre el árbol sintáctico; Semgrep Community Edition ofrece reglas públicas para muchos lenguajes y un plan gratuito en la nube; SonarQube Community Build ofrece un panel autoalojado, pero sin análisis de taint, que queda en las ediciones de pago; y CodeQL ofrece análisis semántico profundo, gratuito solo para repositorios públicos. SAST Studio no compite en capacidad de detección. Su oportunidad está en un hueco estrecho pero real: una herramienta gratuita, autoalojada y ligera, pensada para enseñar, que explica cada hallazgo y cómo corregirlo, mide el progreso del estudiante entre escaneos y tiene reglas pequeñas y legibles que sirven como material de estudio.

Esa propuesta se respalda con datos medidos y no con afirmaciones: en el OWASP Benchmark for Python (1230 casos), SAST Studio obtiene una media de Youden de +20, frente a +17 de Bandit 1.9.4 y +4 de Semgrep CE 1.100.0 con reglas públicas, y +100 en inyección SQL. También se publican sus debilidades: inyección de comandos (−46), XSS (−7) y path traversal (+4), y no sigue datos entre archivos. Semgrep Pro y CodeQL no se evaluaron, por lo que no se afirma que SAST Studio detecte más que ellos. Para la Escuela Profesional de Ingeniería de Sistemas, la oportunidad es contar con una herramienta propia que puede instalarse gratis en un servidor de la universidad sin enviar el código de los estudiantes a terceros.

### Definición del problema

El problema de: la falta de una herramienta de análisis estático de seguridad que enseñe a corregir: las disponibles dan avisos breves sin explicar cómo corregirlos, obligan en muchos casos a subir el código a servicios externos y no permiten medir si un estudiante corrige sus fallos de un trabajo al siguiente.

Afecta a: estudiantes y docentes de cursos de programación y seguridad, y a desarrolladores que aprenden seguridad por su cuenta.

El impacto de esto es: vulnerabilidades que se repiten de un trabajo a otro, revisiones manuales que consumen tiempo del docente, exposición del código de los estudiantes a terceros y una versión 0.1 del propio proyecto frágil (Vercel serverless con límites de 4,5 MB y 300 s, JWT en localStorage, CORS abierto, secretos con valor por defecto, usuarios demo con contraseña en el código, ZIP sin límites e historial solo en el navegador).

Una solución exitosa debería: explicar cada hallazgo con su corrección y ejemplos, conservar el historial y la clasificación de cada hallazgo entre escaneos, ejecutarse en un servidor propio con PostgreSQL y un worker en segundo plano, y cumplir prácticas de seguridad verificables (OWASP ASVS 5.0 nivel 2).

## Descripción de los interesados y usuarios

### Resumen de los interesados

Tabla 1: Identificación y caracterización de interesados (Stakeholders)

| Nombre | Descripción | Responsabilidades |
|---|---|---|
| Escuela Profesional de Ingeniería de Sistemas - UPT | Organización usuaria en la que se emplea la herramienta dentro de los cursos de programación y de calidad. | Proveer el contexto académico, validar el uso didáctico de la herramienta y, si lo decide, alojar una instancia en un servidor propio. |
| Docentes de cursos de programación y seguridad | Profesores que proponen trabajos y revisan el código de sus estudiantes. | Usar los informes, el catálogo de reglas y las métricas para orientar y evaluar el progreso. |
| Estudiantes y desarrolladores | Personas que escriben código y aprenden a reconocer y corregir vulnerabilidades. | Escanear su código, estudiar las explicaciones, corregir y clasificar los hallazgos. |
| Equipo de desarrollo (SINJ) | Integrante del proyecto en el curso Calidad y Pruebas de Software. | Construir, probar, documentar y desplegar SAST Studio, y mantener el catálogo de reglas y el benchmark. |
| Administrador | Usuario del Sistema cuyo correo figura en la lista de administradores de la instalación (ADMIN_EMAILS); también es el responsable técnico de la instalación (Render + Neon o Docker en un servidor propio). | Consultar el uso del producto (RF-13); configurar las variables de entorno, los límites y el proveedor de identidad, vigilar la disponibilidad y las copias de seguridad de la base de datos. |

Fuente Elaboración Propia

Nota. La matriz delimita los interesados directos e indirectos del proyecto, asegurando la correspondencia entre los objetivos didácticos y los requisitos funcionales del software.

### Resumen de los usuarios

Tabla 2: Resumen y clasificación de perfiles de usuario del sistema

| Nombre | Descripción | Responsabilidades |
|---|---|---|
| Visitante | Persona sin sesión que llega a la portada o a las lecciones públicas. | Consultar la portada (RF-02) y las lecciones (RF-03) e iniciar sesión con su cuenta de Google (RF-01). |
| Usuario del Sistema | Persona con sesión iniciada con su cuenta de Google; estudiantes, docentes y desarrolladores usan la misma cuenta. | Gestionar sus proyectos, registrar escaneos, revisar y comentar hallazgos, comparar escaneos, consultar el catálogo de reglas, resolver retos y consultar los ajustes y la información del sistema (RF-04 a RF-12, RF-14 y RF-15). |
| Administrador | Usuario del Sistema cuyo correo figura en la lista de administradores de la instalación. | Consultar el uso del producto (RF-13), además de todo lo que hace el Usuario del Sistema. |

Fuente Elaboración Propia

Nota. Los tres actores son los mismos del SRS (FD03); el Administrador hereda todo lo que hace el Usuario del Sistema. No hay roles por curso: cada usuario solo accede a sus propios proyectos y un recurso ajeno se muestra como "Recurso no encontrado.". Google (proveedor de identidad) y GitHub (origen de los repositorios públicos) son actores secundarios. El worker de análisis, la línea de comandos y la extensión de VS Code no son usuarios ni pantallas.

### Entorno de usuario

Aplicación web servida por HTTPS desde un único origen, con una parte pública (portada y lecciones) y una parte que exige sesión (proyectos, escaneos, hallazgos, reglas, retos, uso, ajustes y "Acerca de"). No hay registro con contraseña: el usuario entra con su cuenta de Google y obtiene una sesión en el servidor. Está publicada en https://sast-studio.onrender.com y puede instalarse en cualquier servidor con Docker.

Equipos de escritorio y portátiles: el uso principal es desde un navegador moderno en laboratorios de la universidad o en casa, con atajos de teclado en la tabla de hallazgos y la paleta de comandos (Ctrl+K).

Terminal, editor y pipeline de integración continua (complementos sin pantalla, no son RF): la línea de comandos python -m sast permite escanear localmente o en GitHub Actions y publicar el SARIF, y la extensión de VS Code escanea el archivo o el proyecto abierto en el editor.

Servidor: en producción, un contenedor en Render (plan gratuito, 512 MB de RAM, 0,1 CPU) con la base de datos en Neon; en local o en un servidor propio, docker compose con PostgreSQL 16 y Valkey.

### Perfiles de los interesados

Tabla 3: Matriz de perfiles de los interesados y criterios de éxito

| Representante | Descripción | Responsabilidad | Criterio de éxito | Nivel de participación |
|---|---|---|---|---|
| Docentes | Profesores de cursos de programación, seguridad o calidad. | Proponer trabajos y revisar el avance en seguridad de sus estudiantes. | Ver en las métricas que los hallazgos corregidos aumentan y que los nuevos disminuyen entre entregas. | Medio (al revisar trabajos y preparar clases). |
| Estudiantes | Usuarios principales que aprenden seguridad con su propio código. | Escanear, entender y corregir sus hallazgos. | Comprender cada hallazgo y corregirlo con el ejemplo propuesto, y superar los retos de corrección. | Alto (en cada entrega o práctica). |
| EPIS - UPT | Organización académica usuaria. | Valorar la adopción de la herramienta en sus cursos. | Disponer de una herramienta gratuita y autoalojada en la que el código no sale de la universidad. | Bajo (decisiones de adopción). |
| Equipo de desarrollo | Integrante del proyecto (SINJ). | Entregar el producto refactorizado y documentado. | CI en verde, benchmark reproducible y despliegue operativo en Render + Neon. | Alto y continuo durante el semestre. |

Fuente Elaboración Propia

Nota. La matriz detalla las expectativas de los grupos de interés y vincula sus criterios de éxito (comprensión del hallazgo, progreso medible y privacidad del código) con los objetivos de calidad del sistema.

### Perfiles de los Usuarios

Tabla 4: Perfiles de los usuarios y patrones de interacción con el sistema

| Rol | Actividades principales | Frecuencia de uso |
|---|---|---|
| Visitante | Leer la portada (RF-02) y las lecciones (RF-03) y entrar con [Continuar con Google] (RF-01). | Ocasional / antes de entrar o al estudiar una vulnerabilidad. |
| Usuario del Sistema (estudiante o desarrollador) | Crear proyectos (RF-04), registrar escaneos de código pegado, ZIP o GitHub (RF-06), revisar los resultados y el panel del hallazgo (RF-07), comparar con el escaneo anterior (RF-08), revisar y comentar hallazgos (RF-09) y resolver retos (RF-11 y RF-12). | Semanal / intensiva en periodos de entrega de trabajos. |
| Usuario del Sistema (docente) | Consultar el catálogo de reglas (RF-10), revisar el detalle del proyecto con sus indicadores (RF-05) y descargar informes HTML o SARIF (RF-07). | Periódica / al preparar clases y revisar entregas. |
| Administrador | Consultar el uso del producto por periodo (RF-13); fuera de la aplicación, desplegar la imagen, ajustar límites por variables de entorno y revisar el estado (/healthz, /readyz). | Ocasional / en cada despliegue o revisión del uso. |

Fuente Elaboración Propia

Nota. La frecuencia y el tipo de interacción determinan los requisitos no funcionales de usabilidad y eficiencia: la interfaz se orienta a equipos de escritorio y la CLI a terminales y pipelines.

### Necesidades de los interesados y usuarios

Tabla 5: Matriz de necesidades de los interesados y usuarios del sistema

| Nro° | Necesidad | Descripción de la Necesidad |
|---|---|---|
| N-01 | Acceso seguro sin contraseñas propias | Los usuarios necesitan entrar con su cuenta de Google, sin crear otra contraseña, con una sesión que no pueda robarse desde el navegador. |
| N-02 | Organización del trabajo por proyectos | Cada estudiante necesita agrupar los escaneos de un mismo trabajo y ver de un vistazo su estado y sus hallazgos abiertos. |
| N-03 | Análisis sin instalación desde varias entradas | Los usuarios necesitan analizar un fragmento pegado, un ZIP del proyecto o un repositorio público de GitHub desde el navegador. |
| N-04 | Seguimiento del escaneo sin bloquear la web | Los usuarios necesitan saber la posición en la cola y el progreso del escaneo, y poder cancelarlo, mientras el análisis corre en segundo plano. |
| N-05 | Explicación didáctica | Los estudiantes necesitan entender qué ocurre, por qué es peligroso y cómo corregirlo, con un ejemplo vulnerable y otro corregido, y su CWE y OWASP. |
| N-06 | Medición del progreso entre escaneos | Docentes y estudiantes necesitan ver qué hallazgos son nuevos, persisten, se corrigieron o reaparecieron, conservando la clasificación decidida. |
| N-07 | Informes en formatos estándar | Los usuarios necesitan entregar o integrar los resultados en SARIF 2.1.0, JSON o HTML, compatibles con GitHub Code Scanning y DefectDojo. |
| N-08 | Privacidad del código y operación gratuita | La organización necesita que el código no salga del servidor propio y que la herramienta pueda instalarse sin costo de licencias. |
| N-09 | Integración en CI y reglas medibles | Desarrolladores y pipelines necesitan ejecutar el análisis por línea de comandos, ampliar las reglas con casos anotados y medir su precisión con un benchmark (se atiende con componentes sin pantalla, no con un RF). |
| N-10 | Practicar la corrección de vulnerabilidades | Los estudiantes necesitan ejercitarse corrigiendo fallos reales con ayuda graduada y saber, sin esperar a un revisor, si su corrección elimina el fallo. |

Fuente Elaboración Propia

Nota. Relación de necesidades de los interesados que constituyen la base de los requerimientos funcionales (RF-01 a RF-15) y de los casos de uso (CUS-01 a CUS-15) del SRS.

## Vista General del Producto

### Perspectiva del producto

SAST Studio es un producto independiente y autoalojado con arquitectura MVC. Se compone de un motor de análisis en Python 3.12 (sast/) con reglas sobre el árbol sintáctico, análisis de taint entre funciones del mismo archivo y reglas YAML heurísticas para JavaScript/TypeScript, PHP, Java, Kotlin, Go, Ruby, C# y plantillas HTML/Vue/Svelte; una API REST /api/v1 en Flask con modelos SQLAlchemy sobre PostgreSQL 16; un worker que procesa la cola de escaneos en segundo plano; y una interfaz web en React 19 con TypeScript servida desde el mismo origen. Se relaciona con tres sistemas externos: el proveedor de identidad (Google OIDC), GitHub como fuente de repositorios públicos y los pipelines CI/CD que consumen su CLI y el SARIF.

### Resumen de capacidades

El sistema ofrece 15 capacidades, una por requerimiento funcional y pantalla, que responden a las necesidades N-01 a N-10:

Tabla 6: Resumen de capacidades del sistema por requerimiento funcional

| RF | Capacidad | Beneficio para el usuario |
|---|---|---|
| RF-01 | Iniciar sesión | Entra con su cuenta de Google, sin crear otra contraseña; la primera vez el sistema crea su usuario y cada usuario ve solo sus datos. |
| RF-02 | Consultar la portada | Sabe qué hace la herramienta, cómo funciona y cuánto detecta antes de entrar. |
| RF-03 | Consultar las lecciones | Aprende cada una de las 22 vulnerabilidades y cómo corregirla, con un ejemplo vulnerable y otro corregido, sin necesidad de una cuenta. |
| RF-04 | Gestionar proyectos | Agrupa los escaneos de un mismo trabajo y crea un proyecto que lleva directo a "Nuevo escaneo". |
| RF-05 | Consultar el detalle del proyecto | Ve los indicadores, la evolución entre escaneos y los hallazgos abiertos, y puede renombrar o eliminar el proyecto. |
| RF-06 | Registrar un escaneo | Analiza código pegado, un ZIP o un repositorio público de GitHub con las reglas que elija. |
| RF-07 | Consultar los resultados del escaneo | Sigue el avance, revisa los hallazgos con filtros y la explicación de cada uno, cancela el escaneo y descarga el informe SARIF, JSON o HTML. |
| RF-08 | Comparar escaneos | Sabe qué hallazgos son nuevos, cuáles corrigió y cuáles reaparecieron respecto al escaneo anterior. |
| RF-09 | Gestionar el hallazgo | Deja constancia de la revisión de cada hallazgo, con justificación cuando corresponde y comentarios en el historial. |
| RF-10 | Consultar el catálogo de reglas | Conoce qué comprueba cada una de las 22 reglas, por qué importa y cómo se corrige. |
| RF-11 | Consultar los retos de corrección | Elige uno de los 8 retos y ve cuántos superó. |
| RF-12 | Resolver un reto de corrección | Corrige código vulnerable con pistas y sabe al momento si su corrección elimina el fallo sin introducir otro. |
| RF-13 | Consultar el uso del producto | El Administrador mide usuarios activos, escaneos, hallazgos corregidos y retos superados en el periodo elegido. |
| RF-14 | Consultar los ajustes | Ve su sesión, elige el tema claro u oscuro, conoce los límites de la instalación y cierra la sesión. |
| RF-15 | Consultar la información del sistema | Conoce qué hace y qué no hace la herramienta y la versión del motor. |

Fuente Elaboración Propia

Nota. Cada capacidad corresponde a una pantalla del sistema; los nombres de los RF son los mismos del SRS (FD03) y del SAD (FD04).

Además, sin pantalla propia (no son RF): el worker que procesa la cola en segundo plano y recupera los escaneos interrumpidos; los informes SARIF 2.1.0, JSON y HTML que se descargan en RF-07; la supresión justificada desde el código (# sast: ignore y # nosec); la línea de comandos python -m sast (scan, rules, test-rules y bench) para CI/CD; y la extensión de VS Code.

### Suposiciones y dependencias

**Conectividad:** Los usuarios necesitan conexión a internet para usar la instancia publicada; en una instalación en la red de la universidad basta con la red local, salvo para el inicio de sesión con Google y la descarga de repositorios de GitHub.

**Proveedor de identidad:** El inicio de sesión depende de Google OIDC (o de otro proveedor OIDC configurado con OIDC_ISSUER); si el proveedor no está disponible no se puede iniciar sesión.

**Servicios de alojamiento gratuitos:** La instancia publicada depende de los planes gratuitos de Render (web y worker en un contenedor, 512 MB de RAM, 0,1 CPU, se duerme tras 15 min sin uso) y de Neon (PostgreSQL de 1 GB); sus condiciones pueden cambiar.

**GitHub:** El escaneo de repositorios depende de la descarga del zipball desde GitHub, con límites de tamaño y tiempo, y solo funciona con repositorios públicos.

**Conocimientos previos:** Se asume que los usuarios conocen la programación básica; la herramienta explica la vulnerabilidad, pero no enseña el lenguaje.

### Costos y precios

Presupuesto de desarrollo: corresponde al esfuerzo de desarrollo durante 13 semanas (semestre 2026-II), a cargo de un solo integrante y con su equipo y servicios propios; su estimación detallada en soles figura en el Informe de Factibilidad (FD01).

Costo de operación: S/ 0 mensuales con la configuración actual, porque Render, Neon, Render Key Value, GitHub, GitHub Actions, SonarCloud, Snyk y el proveedor Google OIDC son gratuitos para el proyecto.

Opción de escalado (estimada): Render Starter cuesta aproximadamente 7 USD al mes por servicio (≈ S/ 26). Como alternativa, el diseño autoalojado permite instalarlo gratis en un servidor de la universidad.

### Licenciamiento e instalación

Modelo de licencia: Software de código abierto con licencia MIT, desarrollado con fines académicos. Las reglas públicas de Semgrep no se incluyen ni se redistribuyen; Semgrep CE solo se usa como referencia en el benchmark.

Proceso de instalación: Al ser una aplicación web, los usuarios finales no instalan nada: el Visitante abre la portada en el navegador (RF-02) y entra con [Continuar con Google] (RF-01). El administrador copia .env.example a .env, define los secretos y el proveedor de identidad (GOOGLE_CLIENT_ID y GOOGLE_CLIENT_SECRET), escribe en ADMIN_EMAILS los correos que verán "Uso del producto" (RF-13) y ejecuta docker compose up, que levanta PostgreSQL, Valkey, las migraciones, la aplicación web y el worker. En Render el despliegue se describe en render.yaml. Para usar solo la línea de comandos basta con pip install -e . y Python 3.11 o superior; la extensión de VS Code se instala aparte desde su paquete .vsix.

## Características del producto

Las funcionalidades del sistema son 15 requerimientos funcionales, uno por pantalla, con los mismos números y nombres del SRS (FD03) y del SAD (FD04). Se agrupan en los paquetes del SRS:

P1 · Sitio público: Consultar la portada (RF-02): qué hace, cómo funciona, cuánto detecta, para quién es, la tabla de lecciones, qué no hace y las preguntas frecuentes; y, en el paquete Lecciones, Consultar las lecciones (RF-03): la lista de las 22 lecciones y cada lección con su corrección, sus ejemplos y el reto relacionado.

P2 · Acceso: Iniciar sesión (RF-01) con [Continuar con Google]; alta automática la primera vez, cierre de sesión desde el menú de cuenta o desde "Ajustes" y sesión que caduca tras 120 minutos sin actividad o 12 horas desde que se entró.

P3 · Proyectos: Gestionar proyectos (RF-04: lista "Proyectos" y diálogo "Nuevo proyecto"); Consultar el detalle del proyecto (RF-05: indicadores, gráficas de evolución, pestañas "Escaneos" y "Hallazgos abiertos", renombrar y eliminar); Registrar un escaneo (RF-06: pegar código, subir un ZIP o indicar un repositorio de GitHub, y elegir las reglas); Consultar los resultados del escaneo (RF-07: progreso, cancelación, resumen, filtros, panel del hallazgo y descarga del informe); Comparar escaneos (RF-08: nuevos, corregidos y reabiertos); y Gestionar el hallazgo (RF-09: revisión con justificación, comentarios e historial).

P4 · Retos: Consultar los retos de corrección (RF-11: los 8 retos con su nivel, CWE y progreso) y Resolver un reto de corrección (RF-12: editor, pistas, [Comprobar] y veredicto).

P5 · Reglas: Consultar el catálogo de reglas (RF-10: búsqueda por nombre o CWE, filtro por lenguaje y detalle de cada regla con su explicación y ejemplos).

P6 · Administración: Consultar el uso del producto (RF-13), solo para el Administrador: usuarios activos, escaneos, hallazgos, retos y tiempos por periodo.

P7 · Cuenta y sistema: Consultar los ajustes (RF-14: sesión, apariencia, tus datos y límites de la instalación) y Consultar la información del sistema (RF-15: qué hace, qué no hace y la versión del motor).

## Restricciones

Alcance del análisis: el análisis de taint es entre funciones, pero dentro de cada archivo; no sigue datos entre archivos y fuera de Python solo hay heurísticas. Se omiten pruebas, dependencias y archivos minificados.

El código nunca se ejecuta: solo se lee como texto; el ZIP o el código pegado se borran al terminar el escaneo y los secretos detectados se guardan enmascarados.

Límites de entrada y cuotas: código pegado de hasta 1024 KB, ZIP y repositorios con límites de tamaño, número de archivos y razón de compresión; máximo 30 escaneos por hora y 2 simultáneos por usuario.

Propiedad de los datos: cada usuario solo ve y modifica sus propios proyectos, escaneos y hallazgos, y un recurso ajeno se muestra como "Recurso no encontrado."; solo el Administrador ve "Uso del producto" (RF-13).

Recursos del plan gratuito: en Render la web y el worker comparten un contenedor de 512 MB y 0,1 CPU, el servicio se duerme a los 15 minutos sin uso y un escaneo largo termina con resultado parcial al agotar su tiempo límite.

## Rangos de calidad

Seguridad (RNF-01): cumplimiento del nivel 2 de OWASP ASVS 5.0 como referencia: secretos solo por variables de entorno, sesión en el servidor con cookie HttpOnly, Secure y SameSite=Strict, OIDC con PKCE, CSRF, cabeceras CSP y HSTS, recursos ajenos con respuesta 404, límites de ZIP y auditoría de solo inserción.

Fiabilidad (RNF-02): cola en PostgreSQL con SKIP LOCKED, cada escaneo corre en un proceso aislado con tiempo límite y devuelve un resultado parcial al agotarlo, y el reaper reencola los trabajos de un worker caído (hasta 3 intentos).

Eficiencia de desempeño (RNF-03): medida en Render free (0,1 CPU y 512 MB): un repositorio de 344 archivos se analiza en unos 2 minutos, el repositorio más grande probado (django, 1143 archivos) tarda 107 s y el pico de memoria es de 353 MB y repetir un escaneo del mismo contenido baja de 125 s a 9 s gracias a la caché.

Mantenibilidad (RNF-04): arquitectura MVC con capa de servicios, motor separado de la API, migraciones Alembic, cada regla con al menos un verdadero positivo y un verdadero negativo anotados, y análisis continuo con SonarCloud, Semgrep y Snyk.

Usabilidad (RNF-05): como objetivo de diseño, interfaz en español basada en un sistema de diseño (shadcn/ui), con explicación didáctica de cada hallazgo, filtros guardados en la URL y atajos de teclado; se siguen las pautas WCAG 2.1 AA, sin auditoría formal realizada.

Portabilidad (RNF-06): imagen Docker multietapa con usuario sin privilegios para la web y el worker; docker compose en local y Render con Neon en la nube, configurados solo por variables de entorno.

Compatibilidad (RNF-07): informes SARIF 2.1.0 aceptados por GitHub Code Scanning y DefectDojo, API REST descrita en OpenAPI 3 y CLI con códigos de salida para pipelines de CI/CD.

## Precedencia y Prioridad

Precedencia: los requerimientos se usan en este orden: el Visitante conoce la herramienta en la portada (RF-02) y en las lecciones (RF-03) e inicia sesión (RF-01); con sesión crea un proyecto (RF-04), que lleva a registrar un escaneo (RF-06); el escaneo se sigue y se revisa en sus resultados (RF-07), desde donde se compara con el anterior (RF-08) y se abre cada hallazgo (RF-09); el detalle del proyecto (RF-05) reúne sus escaneos y hallazgos. El catálogo de reglas (RF-10) y los retos (RF-11 y RF-12) apoyan el aprendizaje; los ajustes (RF-14) y la información del sistema (RF-15) son consultas de apoyo, y el uso del producto (RF-13) es solo para el Administrador. La prioridad se fija con la metodología MoSCoW, igual que en el SAD (FD04):

Must (obligatorio, implementado; prioridad Alta):

RF-01 Iniciar sesión.

RF-04 Gestionar proyectos y RF-05 Consultar el detalle del proyecto.

RF-06 Registrar un escaneo.

RF-07 Consultar los resultados del escaneo.

RF-09 Gestionar el hallazgo.

Should (importante, implementado; prioridad Media):

RF-02 Consultar la portada y RF-03 Consultar las lecciones.

RF-08 Comparar escaneos y RF-10 Consultar el catálogo de reglas.

RF-11 Consultar los retos de corrección y RF-12 Resolver un reto de corrección.

Sin pantalla (no son RF): worker en segundo plano con recuperación de escaneos interrumpidos, informes SARIF, JSON y HTML y línea de comandos para CI/CD.

Could (deseable, implementado; prioridad Baja):

RF-13 Consultar el uso del producto, RF-14 Consultar los ajustes y RF-15 Consultar la información del sistema.

Sin pantalla (no son RF): supresión justificada desde el código, extensión de VS Code y ampliación del catálogo con reglas Python o YAML medidas con el benchmark.

Won't (fuera de esta versión):

Seguimiento del dato entre archivos distintos, análisis de taint sensible a claves de diccionario, sink de XSS en vistas Flask y repositorios privados de GitHub.

## Otros requerimientos del producto

a. Estándares legales: Cumplimiento de la Ley N.° 29733, Ley de Protección de Datos Personales del Perú, para el correo y el nombre de los usuarios (solo se guardan los datos necesarios para la sesión); licencia MIT del proyecto y respeto de las licencias de terceros (las reglas de Semgrep y el OWASP Benchmark, GPL-3.0, no se copian en el repositorio).

b. Estándares de comunicación: HTTPS con TLS en producción; API REST /api/v1 con JSON documentada en OpenAPI; informes en SARIF 2.1.0 (OASIS), JSON y HTML; autenticación con OpenID Connect y PKCE (RFC 7636).

c. Estándares de cumplimiento de plataforma: navegadores modernos (Google Chrome, Microsoft Edge, Mozilla Firefox); contenedor Docker con Python 3.12 y PostgreSQL 16; despliegue en Render con Neon o con docker compose en cualquier servidor Linux.

d. Estándares de calidad: modelo de calidad ISO/IEC 25010 para los RNF; integración continua en GitHub Actions con pruebas en SQLite y PostgreSQL 16 (más de 210 pruebas de backend y 90 de la web), autoanálisis con SAST Studio y Bandit, y análisis estático externo con SonarCloud, Semgrep y Snyk.

e. Estándares de seguridad: OWASP ASVS 5.0 nivel 2 como objetivo y OWASP Top 10:2021 y CWE como clasificación de los hallazgos; cookies __Host- HttpOnly Secure SameSite=Strict, CSRF, CSP y HSTS, autorización por objeto y secretos solo por variables de entorno.

## CONCLUSIONES

Valor didáctico definido: SAST Studio no busca detectar más que Bandit, Semgrep, SonarQube o CodeQL, sino enseñar a corregir: explica cada hallazgo y cómo corregirlo, hace practicar con retos y mide el progreso entre escaneos, un hueco que las herramientas gratuitas existentes no cubren.

Alcance definido por pantallas: los 15 requerimientos funcionales (RF-01 a RF-15), uno por pantalla, cubren el flujo completo desde la portada y las lecciones hasta la revisión de cada hallazgo y los retos de corrección, con los mismos nombres en FD02, FD03, FD04 y FD05.

Afirmaciones respaldadas por datos: el benchmark reproducible sobre OWASP Benchmark for Python (Youden +20 frente a +17 de Bandit y +4 de Semgrep CE) permite comunicar fortalezas y debilidades sin exagerar.

Infraestructura y seguridad robustas: el paso de Vercel serverless a un contenedor con worker, PostgreSQL y autenticación OIDC con sesión en el servidor resuelve las fragilidades de la versión 0.1.

Viabilidad económica: la operación cuesta S/ 0 con los planes gratuitos de Render y Neon, y el diseño autoalojado permite instalarlo en un servidor de la universidad sin costo de licencias.

## RECOMENDACIONES

Corregir las debilidades medidas: implementar taint sensible a claves de diccionario, modelar sh -c en subprocess y el sink de XSS en vistas Flask, y volver a medir con sast bench.

Validar con usuarios reales: realizar una prueba piloto con estudiantes de un curso para comprobar que las explicaciones se entienden y ajustar su redacción.

Vigilar los límites del plan gratuito: si el uso de un curso completo satura los 512 MB y 0,1 CPU de Render, pasar a Render Starter o a un servidor de la universidad.

Mantener la documentación coherente con el código: actualizar el benchmark, el README y estos documentos en cada versión, y no publicar cifras que no salgan de una medición.

## BIBLIOGRAFÍA

Johnson, B., Song, Y., Murphy-Hill, E., & Bowdidge, R. (2013). Why don't software developers use static analysis tools to find bugs? En Proceedings of the 35th International Conference on Software Engineering (ICSE 2013) (pp. 672-681). IEEE.

Li, K., Chen, S., Fan, L., Feng, R., Liu, H., Liu, C., Liu, Y., & Chen, Y. (2023). Comparison and evaluation on static application security testing (SAST) tools for Java. En Proceedings of the 31st ACM Joint European Software Engineering Conference and Symposium on the Foundations of Software Engineering (ESEC/FSE 2023). ACM.

International Organization for Standardization. (2018). ISO/IEC/IEEE 29148:2018. Systems and software engineering - Life cycle processes - Requirements engineering. ISO.

Congreso de la República del Perú. (2011). Ley N.° 29733: Ley de Protección de Datos Personales. Diario Oficial El Peruano.

IEEE Computer Society. (1998). IEEE Std 830-1998: Recommended Practice for Software Requirements Specifications. IEEE Computer Society.

## WEBGRAFÍA

OWASP Foundation. (2021). OWASP Top 10:2021. Recuperado el 14 de noviembre de 2026, de https://owasp.org/Top10/

MITRE Corporation. (s. f.). CWE - Common Weakness Enumeration. Recuperado el 14 de noviembre de 2026, de https://cwe.mitre.org/

OWASP Foundation. (2025). OWASP Application Security Verification Standard 5.0. Recuperado el 14 de noviembre de 2026, de https://github.com/OWASP/ASVS

OASIS. (2020). SARIF Version 2.1.0. Recuperado el 14 de noviembre de 2026, de https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html

IETF. (2015). RFC 7636: Proof Key for Code Exchange by OAuth Public Clients. Recuperado el 14 de noviembre de 2026, de https://www.rfc-editor.org/rfc/rfc7636

OWASP Foundation. (s. f.). OWASP Benchmark for Python. Recuperado el 14 de noviembre de 2026, de https://github.com/OWASP-Benchmark/BenchmarkPython

PyCQA. (s. f.). Bandit documentation. Recuperado el 14 de noviembre de 2026, de https://bandit.readthedocs.io/

Semgrep. (s. f.). Semgrep documentation y planes. Recuperado el 14 de noviembre de 2026, de https://semgrep.dev/docs/ y https://semgrep.dev/pricing

SonarSource. (s. f.). SonarQube Community Build documentation. Recuperado el 14 de noviembre de 2026, de https://docs.sonarsource.com/sonarqube-community-build/

GitHub. (s. f.). CodeQL documentation. Recuperado el 14 de noviembre de 2026, de https://codeql.github.com/docs/

Render. (s. f.). Deploy for Free. Recuperado el 14 de noviembre de 2026, de https://render.com/docs/free

Render. (s. f.). Blueprint YAML Reference. Recuperado el 14 de noviembre de 2026, de https://render.com/docs/blueprint-spec

Neon. (s. f.). Neon plans. Recuperado el 14 de noviembre de 2026, de https://neon.com/docs/introduction/plans
