# Code Auditor

Herramienta en Python (sin dependencias) que analiza código fuente **Python** y responde tres preguntas:

1. **¿Fue generado con IA?** Puntaje 0–100 con las señales de estilo que lo justifican.
2. **¿Qué errores tiene?** Sintaxis, nombres no definidos, división entre cero, argumentos inválidos, bucles infinitos, SQL injection, etc. (17 reglas).
3. **¿Qué malas prácticas contiene?** Funciones largas, complejidad alta, credenciales en el código, `except:` desnudo, duplicación, PEP 8, etc. (33 reglas).

> La detección de IA es una **estimación heurística**, no una prueba concluyente.

## Requisitos
Python 3.8 o superior. No hay que instalar nada más.

## Versión online (GitHub Pages)
La carpeta `docs/` contiene la página con la teoría y la herramienta funcionando dentro del navegador (usa Pyodide). Para publicarla: **Settings → Pages → Deploy from a branch → main → /docs**.

## Uso con pantalla web en tu computadora
```bash
python app.py
```
Se abre `http://127.0.0.1:8000`. Arrastra archivos `.py`, una carpeta o un `.zip`, pulsa **Analizar código** y verás el informe en la misma pantalla. Desde ahí puedes descargarlo en HTML o JSON.
El servidor solo escucha en tu equipo (127.0.0.1): el código subido no sale de tu computadora.

## Uso por línea de comandos
```bash
python code_auditor.py RUTA                      # informe en consola
python code_auditor.py RUTA --html informe.html  # informe HTML
python code_auditor.py RUTA --json informe.json  # resultado en JSON
```
Prueba rápida con el proyecto de ejemplo:
```bash
python code_auditor.py examples/proyecto_demo
```

## Estructura
```
code-auditor/
├── app.py               # servidor web local
├── code_auditor.py      # motor de análisis (IA, errores, malas prácticas) y CLI
├── web/index.html       # pantalla para subir archivos (versión con servidor local)
├── docs/                # página para GitHub Pages: teoría + herramienta en el navegador
├── examples/            # proyecto de prueba (uno "humano" y otro "tipo IA")
├── tests/               # pruebas automáticas
└── .github/workflows/   # CI que ejecuta las pruebas en cada push
```

## Cómo funciona
- **Errores y malas prácticas:** el código se convierte en un árbol sintáctico (`ast`) y se le aplican reglas. No se ejecuta el código analizado.
- **Detección de IA:** se miden señales de estilo (docstrings uniformes, type hints en todo, comentarios que repiten el código, frases típicas de asistentes, emojis…) y se restan señales humanas (TODO, código comentado, nombres mezclados, prints de depuración).

## Limitaciones
- Solo analiza Python.
- La regla de nombres no definidos se desactiva en archivos con `from x import *`.
- Un puntaje alto de IA no prueba autoría; úsalo como indicio y revisa las señales.

## Pruebas
```bash
python -m unittest discover -s tests -v
```

## Licencia
MIT
