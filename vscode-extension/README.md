# SAST Studio para VS Code

Marca las vulnerabilidades de seguridad de tu código mientras escribes y **te enseña a
corregirlas**. Usa el motor de [SAST Studio](https://github.com/UPT-FAING-EPIS/proyecto-si784-2026-ii-cevichito)
en tu propio equipo: el código no sale de tu máquina.

## Qué hace

- **Hallazgos en el editor.** Al abrir o guardar un archivo, las vulnerabilidades aparecen
  subrayadas y en el panel **Problemas**. Ejemplos: inyección SQL o de comandos, XSS, path
  traversal, secretos en el código, criptografía débil o deserialización insegura.
- **Explicación al pasar el ratón:** qué ocurre, cómo corregirlo y el recorrido del dato, desde
  la entrada del usuario hasta la línea peligrosa.
- **Acciones rápidas** (bombilla o `Ctrl+.`):
  - **Ver cómo corregir:** abre la lección de la regla, con un ejemplo vulnerable y otro corregido.
  - **Pedir al agente que lo corrija:** manda el hallazgo al chat de IA del editor.
  - **Ignorar en esta línea:** inserta `# sast: ignore[regla] reason: …` si es un falso positivo.
- **Escanear el proyecto entero:** comando **SAST Studio: Escanear el proyecto**.
- **Skill y agente de IA:** el comando **SAST Studio: Instalar la skill y el agente en este
  proyecto** añade, para GitHub Copilot y para Claude:
  - la skill **`sast-studio`** (`/sast-studio` en el chat), que escanea, corrige con el cambio
    mínimo y vuelve a escanear para comprobarlo;
  - el agente **Tutor de seguridad**, que primero te da pistas para que corrijas tú y solo
    después, si se lo pides, aplica la corrección.
- **Herramienta `#sastEscanear`:** los agentes del editor pueden escanear archivos por sí mismos.

## Requisitos

Python 3.11 o superior con el motor instalado:

```bash
pip install "git+https://github.com/UPT-FAING-EPIS/proyecto-si784-2026-ii-cevichito"
```

La extensión busca el motor en el `.venv` del proyecto y en el `PATH`. Si lo tienes en otro
intérprete, indícalo en el ajuste `sastStudio.pythonPath`.

## Ajustes

| Ajuste | Por defecto | Para qué |
|---|---|---|
| `sastStudio.pythonPath` | vacío | Intérprete de Python con el motor instalado. |
| `sastStudio.scanOnSave` | `true` | Escanear al guardar. |
| `sastStudio.scanOnOpen` | `true` | Escanear al abrir. |
| `sastStudio.minConfidence` | `low` | Confianza mínima: `low` incluye las reglas heurísticas. |
| `sastStudio.docsBaseUrl` | documentación del proyecto | Enlace de cada regla. |

## Lenguajes

Python con análisis completo (árbol sintáctico y seguimiento del dato entre funciones de un
mismo archivo). JavaScript/TypeScript, PHP, Java, Go, Ruby y C#, con reglas heurísticas de menor
confianza.
