---
name: sast-studio
description: Encuentra y corrige vulnerabilidades de seguridad (inyección SQL o de comandos, XSS, path traversal, secretos en el código, criptografía débil, deserialización insegura…) con el analizador SAST Studio, explicando cada corrección. Úsala cuando pidan revisar la seguridad de un archivo o proyecto, corregir un hallazgo de SAST Studio o entender por qué un código es vulnerable.
argument-hint: "[archivo o carpeta] o la descripción del hallazgo"
---

# Corregir vulnerabilidades con SAST Studio

SAST Studio analiza el código en la máquina del usuario: el código no sale del equipo. Cada
hallazgo trae la regla (`py/sql-injection`…), la línea, la severidad, el recorrido del dato desde
la entrada hasta el uso peligroso y cómo corregirlo.

## 1. Escanear

- Si tienes la herramienta **`#sastEscanear`** (extensión de VS Code de SAST Studio), úsala con la
  ruta del archivo o carpeta, o vacía para el archivo activo.
- Si no, ejecuta en la terminal:

  ```bash
  python -m sast scan <archivo-o-carpeta> -f json
  ```

  Si falla con «No module named sast», el motor no está instalado. Indica al usuario el comando:
  `pip install "git+https://github.com/UPT-FAING-EPIS/proyecto-si784-2026-ii-cevichito"`.

Lee los hallazgos con `suppressed: false`. Ordénalos por severidad: `critical`, `high`, `medium`,
`low`, `info`.

## 2. Entender cada hallazgo antes de tocar el código

- Para la explicación oficial de una regla: `python -m sast rules --format json` y busca su `id`
  (campos `explanation`, `remediation`, `example_bad`, `example_good`).
- Sigue el `trace`: de dónde viene el dato (la fuente) y dónde se vuelve peligroso (el sink).
- Comprueba si es un falso positivo de verdad (por ejemplo, un MD5 usado solo como checksum).
  Si lo crees, **dilo y pide confirmación** antes de suprimirlo.

## 3. Corregir

Haz el **cambio mínimo** que sigue la `remediation` de la regla, en el sink o lo más cerca de él.
Correcciones típicas:

| Regla | Corrección |
|---|---|
| `py/sql-injection` | Consulta parametrizada: `cur.execute("... WHERE id = ?", (uid,))`. Nunca `%`, `+`, f-strings ni `.format()` en el SQL. |
| `py/command-injection` | `subprocess.run([...], shell=False)` con lista de argumentos; `shlex.quote()` si de verdad hace falta una cadena. |
| `py/path-traversal` | `secure_filename()` o `Path(base, nombre).resolve()` y comprobar que sigue dentro de `base`. |
| `py/xss` | Plantillas con autoescape (`render_template`), o `markupsafe.escape()`. |
| `generic/hardcoded-secret` | Leer de `os.environ["NOMBRE"]` sin valor por defecto; avisar de que el secreto filtrado hay que rotarlo. |
| `py/weak-hash` / `py/insecure-password-hash` | `hashlib.sha256` para integridad; `bcrypt`/`argon2` para contraseñas. |
| `py/insecure-deserialization` | `json` en vez de `pickle`; `yaml.safe_load`. |
| `py/insecure-random` | Módulo `secrets` para tokens y claves. |

No cambies la lógica del programa más allá de lo necesario y no añadas dependencias sin avisar.

Solo si el usuario confirma un falso positivo, suprímelo encima de la línea, con motivo:

```python
# sast: ignore[py/weak-hash] reason: checksum de caché, no es seguridad
```

## 4. Comprobar

Vuelve a escanear **el mismo archivo**. El hallazgo debe haber desaparecido y no debe aparecer
ninguno nuevo. Si sigue, revisa el `trace`: probablemente corregiste un punto que no es el sink.

## 5. Explicar

Para cada hallazgo corregido, resume en 2–3 líneas: **qué ocurría**, **por qué era peligroso**
(qué podría hacer un atacante) y **qué cambiaste**. Termina con el resultado del nuevo escaneo.
