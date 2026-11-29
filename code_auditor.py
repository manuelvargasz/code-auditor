#!/usr/bin/env python3
"""
code_auditor.py - Auditor de código fuente Python (LABORATORIO)

Recibe un archivo .py o una carpeta (proyecto) y realiza 3 análisis:
  1) Detecta si el código probablemente fue generado con IA (heurísticas de estilometría).
  2) Identifica ERRORES (sintaxis, bugs lógicos, llamadas inválidas, etc.).
  3) Identifica MALAS PRÁCTICAS (complejidad, seguridad, estilo, duplicación, etc.).

Uso:
  python code_auditor.py RUTA                      # informe en consola
  python code_auditor.py RUTA --json salida.json   # además guarda JSON
  python code_auditor.py RUTA --html informe.html  # además guarda informe HTML

Sin dependencias externas (solo librería estándar, Python 3.8+).
"""
import argparse
import ast
import builtins
import hashlib
import html
import io
import json
import re
import statistics
import sys
import tokenize
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path

IGNORED_DIRS = {"venv", ".venv", "env", "__pycache__", ".git", "node_modules", "build", "dist", ".idea"}
SEV_ORDER = {"alta": 0, "media": 1, "baja": 2}


@dataclass
class Finding:
    category: str   # "ERROR" | "MALA_PRACTICA"
    severity: str   # alta | media | baja
    file: str
    line: int
    rule: str
    message: str


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------
def collect_files(root: Path):
    if root.is_file():
        return [root]
    out = []
    for p in sorted(root.rglob("*.py")):
        if not any(part in IGNORED_DIRS for part in p.parts):
            out.append(p)
    return out


def comments_of(src: str):
    """Devuelve lista de (linea, texto_comentario)."""
    res = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT:
                res.append((tok.start[0], tok.string.lstrip("#").strip()))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return res


def complexity(fn):
    c = 1
    for n in ast.walk(fn):
        if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.Assert)):
            c += 1
        elif isinstance(n, ast.BoolOp):
            c += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            c += 1 + len(n.ifs)
    return c


NEST = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)


def max_depth(node, d=0):
    m = d
    for ch in ast.iter_child_nodes(node):
        is_elif = (isinstance(node, ast.If) and isinstance(ch, ast.If)
                   and len(node.orelse) == 1 and node.orelse[0] is ch)
        inc = 1 if (isinstance(ch, NEST) and not is_elif) else 0
        m = max(m, max_depth(ch, d + inc))
    return m


def functions_in(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def loop_can_exit(loop):
    """¿El while True tiene break/return/raise/sys.exit alcanzable?"""
    def visit(nodes, in_nested_loop):
        for n in nodes:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(n, (ast.Return, ast.Raise)):
                return True
            if isinstance(n, ast.Break) and not in_nested_loop:
                return True
            if isinstance(n, ast.Call):
                f = n.func
                name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
                if name in ("exit", "quit", "_exit", "abort"):
                    return True
            nested = in_nested_loop or isinstance(n, (ast.For, ast.AsyncFor, ast.While))
            if visit(list(ast.iter_child_nodes(n)), nested):
                return True
        return False
    return visit(loop.body, False)


# --------------------------------------------------------------------------
# 2) ERRORES
# --------------------------------------------------------------------------
def check_errors(tree, src, path):
    F = []
    add = lambda sev, line, rule, msg: F.append(Finding("ERROR", sev, path, line, rule, msg))

    # --- nombres no definidos (aproximación a nivel de módulo)
    bound = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__package__", "__spec__"}
    star_import = False
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(n.name)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            a = n.args
            for x in a.posonlyargs + a.args + a.kwonlyargs:
                bound.add(x.arg)
            if a.vararg:
                bound.add(a.vararg.arg)
            if a.kwarg:
                bound.add(a.kwarg.arg)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            bound.add(n.id)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for al in n.names:
                if al.name == "*":
                    star_import = True
                bound.add((al.asname or al.name).split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            bound.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            bound.update(n.names)
    if not star_import:
        reported = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in bound:
                if n.id not in reported:
                    reported.add(n.id)
                    add("alta", n.lineno, "E001-nombre-no-definido",
                        f"El nombre '{n.id}' se usa pero nunca se define (NameError en ejecución).")

    # --- imports sin usar
    if not path.endswith("__init__.py"):
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        for n in ast.walk(tree):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for al in n.names:
                    nm = (al.asname or al.name).split(".")[0]
                    if nm != "*" and nm not in used:
                        add("baja", n.lineno, "E002-import-sin-uso", f"Import '{nm}' nunca se utiliza.")

    # --- variables locales asignadas y no usadas
    for fn in functions_in(tree):
        stores, loads = {}, set()
        declared = set()
        for n in ast.walk(fn):
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                declared.update(n.names)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                loads.add(n.id)
        for st in ast.walk(fn):
            if isinstance(st, ast.Assign):
                for t in st.targets:
                    if isinstance(t, ast.Name) and not t.id.startswith("_"):
                        stores.setdefault(t.id, st.lineno)
        for name, ln in stores.items():
            if name not in loads and name not in declared:
                add("baja", ln, "E003-variable-sin-uso",
                    f"Variable '{name}' en '{fn.name}()' se asigna pero nunca se lee.")

    # --- argumento por defecto mutable
    for fn in functions_in(tree):
        for d in fn.args.defaults + [x for x in fn.args.kw_defaults if x is not None]:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)) or (
                    isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in ("list", "dict", "set")):
                add("alta", d.lineno, "E004-default-mutable",
                    f"'{fn.name}()' usa un valor por defecto mutable: se comparte entre llamadas (bug clásico).")

    for n in ast.walk(tree):
        # división entre cero literal
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod)) \
                and isinstance(n.right, ast.Constant) and n.right.value == 0:
            add("alta", n.lineno, "E005-division-por-cero", "División/módulo entre cero literal (ZeroDivisionError).")
        # 'is' con literales
        if isinstance(n, ast.Compare):
            for op, cmp in zip(n.ops, n.comparators):
                if isinstance(op, (ast.Is, ast.IsNot)):
                    for side in (n.left, cmp):
                        if isinstance(side, ast.Constant) and isinstance(side.value, (str, bytes, int, float)) \
                                and not isinstance(side.value, bool):
                            add("media", n.lineno, "E006-is-con-literal",
                                "Se usa 'is' para comparar con un literal; debe usarse '=='.")
                # comparación consigo mismo
            if len(n.ops) == 1 and ast.dump(n.left) == ast.dump(n.comparators[0]):
                add("media", n.lineno, "E007-comparacion-identica", "Se compara una expresión consigo misma.")
        # assert con tupla
        if isinstance(n, ast.Assert) and isinstance(n.test, ast.Tuple) and n.test.elts:
            add("alta", n.lineno, "E008-assert-tupla", "assert sobre una tupla: siempre es verdadero, nunca falla.")

    # --- código inalcanzable
    for n in ast.walk(tree):
        for fld in ("body", "orelse", "finalbody"):
            lst = getattr(n, fld, None)
            if isinstance(lst, list) and lst and isinstance(lst[0], ast.stmt):
                for i, s in enumerate(lst[:-1]):
                    if isinstance(s, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                        add("media", lst[i + 1].lineno, "E009-codigo-inalcanzable",
                            "Código después de return/raise/break/continue: nunca se ejecuta.")
                        break

    # --- funciones/métodos redefinidos en el mismo ámbito
    scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
    for sc in scopes:
        seen = {}
        for s in sc.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_prop = any(isinstance(d, ast.Attribute) for d in s.decorator_list)
                if s.name in seen and not is_prop and not s.decorator_list:
                    add("media", s.lineno, "E010-redefinicion",
                        f"'{s.name}' ya se definió en la línea {seen[s.name]}; la primera versión queda anulada.")
                seen[s.name] = s.lineno

    # --- métodos sin self / __init__ con return
    for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
        for m in cls.body:
            if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decos = {d.id if isinstance(d, ast.Name) else getattr(d, "attr", "") for d in m.decorator_list}
                if "staticmethod" not in decos:
                    first = m.args.args[0].arg if m.args.args else None
                    if first not in ("self", "cls", "mcs", "metacls"):
                        add("alta", m.lineno, "E011-metodo-sin-self",
                            f"Método '{m.name}' de la clase '{cls.name}' no recibe 'self' como primer parámetro.")
                if m.name == "__init__":
                    for r in ast.walk(m):
                        if isinstance(r, ast.Return) and r.value is not None:
                            add("alta", r.lineno, "E012-init-retorna-valor", "__init__ no debe retornar un valor.")

    # --- bucle infinito probable
    for n in ast.walk(tree):
        if isinstance(n, ast.While) and isinstance(n.test, ast.Constant) and n.test.value is True:
            if not loop_can_exit(n):
                add("alta", n.lineno, "E013-bucle-infinito", "'while True' sin break/return/raise/exit: bucle infinito.")

    # --- archivos abiertos sin 'with'
    with_calls = {id(i.context_expr) for w in ast.walk(tree) if isinstance(w, (ast.With, ast.AsyncWith)) for i in w.items}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "open" and id(n) not in with_calls:
            add("media", n.lineno, "E014-open-sin-with", "open() sin 'with': el archivo puede quedar abierto (fuga de recursos).")

    # --- llamadas con número incorrecto de argumentos (funciones de módulo)
    sigs, counts = {}, Counter()
    for s in tree.body:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            counts[s.name] += 1
            a = s.args
            if not a.vararg and not a.kwarg:
                npos = len(a.posonlyargs) + len(a.args)
                sigs[s.name] = (npos - len(a.defaults), npos, {x.arg for x in a.args + a.kwonlyargs},
                                [x.arg for x in a.kwonlyargs if True][:0])
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in sigs and counts[n.func.id] == 1:
            if any(isinstance(x, ast.Starred) for x in n.args) or any(k.arg is None for k in n.keywords):
                continue
            mn, mx, names, _ = sigs[n.func.id]
            given = len(n.args) + len(n.keywords)
            bad_kw = [k.arg for k in n.keywords if k.arg not in names]
            if len(n.args) > mx or given < mn or bad_kw:
                add("alta", n.lineno, "E015-argumentos-invalidos",
                    f"Llamada a '{n.func.id}()' con argumentos incompatibles con su definición "
                    f"(acepta {mn}-{mx} posicionales{', kw inválidos: ' + ', '.join(bad_kw) if bad_kw else ''}).")

    # --- retornos inconsistentes
    for fn in functions_in(tree):
        if any(isinstance(x, (ast.Yield, ast.YieldFrom)) for x in ast.walk(fn)):
            continue
        rets = [r for r in ast.walk(fn) if isinstance(r, ast.Return)]
        with_val = [r for r in rets if r.value is not None and not (isinstance(r.value, ast.Constant) and r.value.value is None)]
        bare = [r for r in rets if r.value is None or (isinstance(r.value, ast.Constant) and r.value.value is None)]
        falls = fn.body and isinstance(fn.body[-1], (ast.Expr, ast.Assign, ast.AugAssign, ast.For, ast.AsyncFor))
        if with_val and (bare or falls):
            add("media", fn.lineno, "E016-retorno-inconsistente",
                f"'{fn.name}()' retorna valor en algunos caminos y None implícito en otros.")

    # --- SQL por concatenación (error de seguridad/lógica)
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("execute", "executemany") and n.args:
            a0 = n.args[0]
            if isinstance(a0, ast.JoinedStr) or isinstance(a0, ast.BinOp) or \
                    (isinstance(a0, ast.Call) and isinstance(a0.func, ast.Attribute) and a0.func.attr == "format"):
                add("alta", n.lineno, "E017-sql-injection",
                    "Consulta SQL construida por concatenación/f-string: vulnerable a inyección SQL.")
    return F


# --------------------------------------------------------------------------
# 3) MALAS PRÁCTICAS
# --------------------------------------------------------------------------
SECRET_RE = re.compile(r"(password|passwd|pwd|secret|token|api_?key|apikey)", re.I)
SNAKE = re.compile(r"^_{0,2}[a-z][a-z0-9_]*_{0,2}$")
CAMEL = re.compile(r"^_?[A-Z][A-Za-z0-9]*$")
OK_NUMBERS = {0, 1, 2, -1, 10, 100, 0.5}


def check_practices(tree, src, path):
    F = []
    add = lambda sev, line, rule, msg: F.append(Finding("MALA_PRACTICA", sev, path, line, rule, msg))
    lines = src.splitlines()

    # docstring de módulo
    if lines and ast.get_docstring(tree) is None and len(lines) > 30:
        add("baja", 1, "P001-sin-docstring-modulo", "El módulo no tiene docstring descriptivo.")

    for fn in functions_in(tree):
        length = (fn.end_lineno or fn.lineno) - fn.lineno + 1
        if length > 80:
            add("alta", fn.lineno, "P002-funcion-muy-larga", f"'{fn.name}()' tiene {length} líneas (>80). Dividir en funciones.")
        elif length > 40:
            add("media", fn.lineno, "P002-funcion-muy-larga", f"'{fn.name}()' tiene {length} líneas (>40). Considera dividirla.")
        nparams = len(fn.args.args) + len(fn.args.kwonlyargs)
        if nparams > 5:
            add("media", fn.lineno, "P003-muchos-parametros", f"'{fn.name}()' recibe {nparams} parámetros (>5). Agrupar en objeto/dataclass.")
        cc = complexity(fn)
        if cc > 15:
            add("alta", fn.lineno, "P004-complejidad-ciclomatica", f"'{fn.name}()' tiene complejidad ciclomática {cc} (>15).")
        elif cc > 10:
            add("media", fn.lineno, "P004-complejidad-ciclomatica", f"'{fn.name}()' tiene complejidad ciclomática {cc} (>10).")
        d = max_depth(fn)
        if d > 3:
            add("media", fn.lineno, "P005-anidamiento-profundo", f"'{fn.name}()' tiene anidamiento de {d} niveles (>3). Usar guard clauses.")
        if not fn.name.startswith("_") and ast.get_docstring(fn) is None and length > 8:
            add("baja", fn.lineno, "P006-sin-docstring", f"Función pública '{fn.name}()' sin docstring.")
        if not (SNAKE.match(fn.name)):
            add("baja", fn.lineno, "P007-nombre-funcion", f"'{fn.name}' no sigue snake_case (PEP 8).")

    for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
        methods = [m for m in cls.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
        if len(methods) > 15 or ((cls.end_lineno or 0) - cls.lineno) > 300:
            add("alta", cls.lineno, "P008-clase-dios", f"Clase '{cls.name}' con {len(methods)} métodos: demasiadas responsabilidades.")
        if not CAMEL.match(cls.name):
            add("baja", cls.lineno, "P009-nombre-clase", f"Clase '{cls.name}' no sigue CapWords (PEP 8).")
        if ast.get_docstring(cls) is None and not cls.name.startswith("_"):
            add("baja", cls.lineno, "P006-sin-docstring", f"Clase '{cls.name}' sin docstring.")

    prints = []
    nodes_in_assign_const = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and all(isinstance(t, ast.Name) and t.id.isupper() for t in n.targets):
            nodes_in_assign_const.update(id(x) for x in ast.walk(n.value))

    for n in ast.walk(tree):
        if isinstance(n, ast.Global):
            add("media", n.lineno, "P010-global", f"Uso de 'global {', '.join(n.names)}': estado compartido difícil de mantener.")
        if isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names):
            add("media", n.lineno, "P011-import-wildcard", f"'from {n.module} import *' contamina el espacio de nombres.")
        if isinstance(n, ast.ExceptHandler):
            body_pass = len(n.body) == 1 and isinstance(n.body[0], (ast.Pass, ast.Continue))
            if n.type is None:
                add("alta", n.lineno, "P012-except-desnudo", "'except:' captura TODO (incluso KeyboardInterrupt). Captura excepciones específicas.")
            elif isinstance(n.type, ast.Name) and n.type.id in ("Exception", "BaseException") and body_pass:
                add("alta", n.lineno, "P013-excepcion-silenciada", "Excepción genérica capturada y silenciada (pass).")
            elif body_pass:
                add("media", n.lineno, "P013-excepcion-silenciada", "Excepción capturada y silenciada sin registro.")
            elif isinstance(n.type, ast.Name) and n.type.id == "Exception":
                add("baja", n.lineno, "P014-except-generico", "Captura 'Exception' genérica; preferir excepciones concretas.")
        if isinstance(n, ast.Call):
            f = n.func
            fname = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
            full = ast.unparse(f) if hasattr(ast, "unparse") else fname
            if fname in ("eval", "exec") and isinstance(f, ast.Name):
                add("alta", n.lineno, "P015-eval-exec", f"Uso de {fname}(): riesgo de ejecución arbitraria de código.")
            if full in ("os.system", "os.popen"):
                add("alta", n.lineno, "P016-os-system", f"{full}() es inseguro; usar subprocess sin shell.")
            if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in n.keywords):
                add("alta", n.lineno, "P017-shell-true", "subprocess con shell=True: riesgo de inyección de comandos.")
            if full in ("pickle.loads", "pickle.load", "yaml.load", "marshal.loads"):
                add("alta", n.lineno, "P018-deserializacion-insegura", f"{full}() sobre datos no confiables es inseguro.")
            if full in ("hashlib.md5", "hashlib.sha1"):
                add("media", n.lineno, "P019-hash-debil", f"{full}: algoritmo débil para seguridad.")
            if isinstance(f, ast.Name) and f.id == "print":
                prints.append(n.lineno)
            if isinstance(f, ast.Name) and f.id == "range" and n.args and isinstance(n.args[0], ast.Call) \
                    and isinstance(n.args[0].func, ast.Name) and n.args[0].func.id == "len":
                add("baja", n.lineno, "P020-range-len", "range(len(x)) no es pythónico: usa enumerate() o itera directamente.")
        # == None
        if isinstance(n, ast.Compare):
            for op, cmp in zip(n.ops, n.comparators):
                if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(cmp, ast.Constant) and cmp.value is None:
                    add("baja", n.lineno, "P021-comparar-none", "Comparar con None usando ==/!=; usa 'is' / 'is not'.")
                if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(cmp, ast.Constant) and isinstance(cmp.value, bool):
                    add("baja", n.lineno, "P022-comparar-bool", "Comparación explícita con True/False; usa la condición directamente.")
            if isinstance(n.left, ast.Call) and isinstance(n.left.func, ast.Name) and n.left.func.id == "type":
                add("baja", n.lineno, "P023-type-eq", "Comparar type(x) == ...; usa isinstance().")
        # números mágicos
        if isinstance(n, (ast.Compare, ast.BinOp)) and id(n) not in nodes_in_assign_const:
            for sub in ast.iter_child_nodes(n):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, (int, float)) \
                        and not isinstance(sub.value, bool) and sub.value not in OK_NUMBERS \
                        and id(sub) not in nodes_in_assign_const:
                    add("baja", sub.lineno, "P024-numero-magico", f"Número mágico {sub.value}: extraer a una constante con nombre.")
                    break
        # secretos
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) \
                and len(n.value.value) >= 4:
            for t in n.targets:
                nm = t.id if isinstance(t, ast.Name) else (t.attr if isinstance(t, ast.Attribute) else "")
                if nm and SECRET_RE.search(nm):
                    add("alta", n.lineno, "P025-secreto-en-codigo", f"Credencial '{nm}' escrita directamente en el código.")
        # sombreado de builtins
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and hasattr(builtins, n.id) and not n.id.startswith("_"):
            add("media", n.lineno, "P026-sombrea-builtin", f"La variable '{n.id}' oculta el builtin de Python '{n.id}'.")
        # nombres de una letra / no snake_case en variables
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            if len(n.id) == 1 and n.id not in "ijkxyzenfpqs_" and n.id.islower():
                add("baja", n.lineno, "P027-nombre-poco-descriptivo", f"Nombre de variable '{n.id}' poco descriptivo.")
            elif not n.id.isupper() and not SNAKE.match(n.id) and not CAMEL.match(n.id):
                add("baja", n.lineno, "P028-nombre-variable", f"Variable '{n.id}' no sigue snake_case (PEP 8).")

    if len(prints) > 3:
        add("baja", prints[0], "P029-print-en-vez-de-logging", f"{len(prints)} llamadas a print(); usa el módulo logging.")

    # comentarios: TODO y código comentado
    for ln, txt in comments_of(src):
        if re.search(r"\b(TODO|FIXME|HACK|XXX)\b", txt):
            add("baja", ln, "P030-pendiente", f"Marcador pendiente en el código: '{txt[:50]}'.")
        elif looks_like_code(txt):
            add("baja", ln, "P031-codigo-comentado", f"Código comentado: '{txt[:50]}'. Elimínalo (para eso está git).")

    # líneas largas
    long_lines = [i + 1 for i, l in enumerate(lines) if len(l) > 100]
    if long_lines:
        add("baja", long_lines[0], "P032-lineas-largas", f"{len(long_lines)} línea(s) superan 100 caracteres (PEP 8 sugiere 79-99).")
    return F


def looks_like_code(text):
    t = text.strip()
    if len(t) < 5 or " " not in t and "(" not in t:
        return False
    if not re.search(r"[=(){}\[\]:]|^\s*(import|return|print|for|if|while|def)\b", t):
        return False
    try:
        node = ast.parse(t)
    except SyntaxError:
        return False
    return bool(node.body) and not all(isinstance(b, ast.Expr) and isinstance(b.value, (ast.Name, ast.Constant)) for b in node.body)


def check_duplicates(sources, window=5):
    """Detecta bloques de código repetidos entre archivos (o dentro de uno)."""
    F = []
    index = defaultdict(list)
    norm = {}
    for path, src in sources.items():
        rows = []
        for i, l in enumerate(src.splitlines(), 1):
            s = re.sub(r"\s+", " ", l.strip())
            if len(s) >= 12 and not s.startswith("#") and s not in ("else:", "try:", "finally:"):
                rows.append((i, s))
        norm[path] = rows
        for k in range(len(rows) - window + 1):
            h = hashlib.md5("\n".join(r[1] for r in rows[k:k + window]).encode()).hexdigest()
            index[h].append((path, rows[k][0]))
    reported = defaultdict(set)
    for h, locs in index.items():
        if len(locs) >= 2:
            locs = sorted(set(locs))
            p, ln = locs[0]
            if any(abs(ln - r) <= window for r in reported[p]):
                continue
            reported[p].add(ln)
            other = ", ".join(f"{Path(q).name}:{l}" for q, l in locs[1:4])
            F.append(Finding("MALA_PRACTICA", "media", p, ln, "P033-codigo-duplicado",
                             f"Bloque de ~{window}+ líneas duplicado (también en {other}). Extraer a una función."))
    return F


# --------------------------------------------------------------------------
# 1) DETECCIÓN DE CÓDIGO GENERADO CON IA
# --------------------------------------------------------------------------
AI_PHRASES = re.compile(
    r"\b(here'?s|helper function|this function|this method|this class|example usage|note that|ensure that|"
    r"gracefully|robust|comprehensive|seamless(ly)?|leverage|as an ai|certainly|let'?s|edge cases?|"
    r"esta funci[oó]n|este m[eé]todo|esta clase|ejemplo de uso|manejo de errores|casos? borde|de manera robusta|"
    r"asegura(r)? que|a continuaci[oó]n)\b", re.I)
EMOJI = re.compile("[\U0001F300-\U0001FAFF\u2600-\u27BF\u2705\u274C]")
GENERIC = {"result", "results", "data", "temp", "tmp", "item", "items", "value", "values", "output", "response",
           "res", "obj", "helper", "info", "ret", "val", "processed", "final_result"}
HUMAN_SHORT = {"a", "b", "c", "d", "aux", "tmp", "temp1", "x1", "x2", "cont", "cnt", "var", "asd", "foo", "bar", "test1"}


def ai_analyze(src, tree):
    """Devuelve (puntaje 0-100, [(señal, puntos, evidencia)], métricas)."""
    sig = []
    lines = src.splitlines()
    code_lines = [l for l in lines if l.strip() and not l.strip().startswith("#")]
    n_code = max(len(code_lines), 1)
    comments = comments_of(src)
    funcs = functions_in(tree)
    classes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]

    # (a) densidad de comentarios
    density = len(comments) / n_code
    if len(code_lines) >= 20 and density > 0.20:
        sig.append(("Densidad alta de comentarios", 8, f"{len(comments)} comentarios / {n_code} líneas de código ({density:.0%})"))

    # (b) comentarios que repiten lo que hace la línea siguiente
    restating = 0
    for ln, txt in comments:
        nxt = next((lines[i] for i in range(ln, min(ln + 2, len(lines))) if lines[i].strip() and not lines[i].strip().startswith("#")), "")
        cw = {w for w in re.findall(r"[a-záéíóú]{3,}", txt.lower())}
        kw = {w for w in re.split(r"[^a-z0-9]+", nxt.lower()) if len(w) >= 3}
        if cw and len(txt.split()) <= 9 and len(cw & kw) >= max(1, len(cw) // 2):
            restating += 1
    if len(comments) >= 4 and restating / len(comments) > 0.3:
        sig.append(("Comentarios que solo repiten el código", 12, f"{restating}/{len(comments)} comentarios redundantes"))

    # (c) docstrings completos y uniformes
    defs = funcs + classes
    if len(defs) >= 4:
        docs = [ast.get_docstring(d) for d in defs]
        cov = sum(1 for d in docs if d) / len(defs)
        formatted = sum(1 for d in docs if d and re.search(r"\b(Args|Returns|Raises|Parameters|Par[aá]metros|Retorna)\s*:", d))
        if cov >= 0.9:
            sig.append(("Cobertura de docstrings ~100%", 8, f"{cov:.0%} de {len(defs)} funciones/clases documentadas"))
        if docs and formatted / len(defs) >= 0.5:
            sig.append(("Docstrings con secciones Args/Returns uniformes", 12, f"{formatted}/{len(defs)} con formato idéntico"))

    # (d) anotaciones de tipo exhaustivas
    if len(funcs) >= 4:
        full = sum(1 for f in funcs if f.returns is not None and all(a.annotation is not None for a in f.args.args if a.arg not in ("self", "cls")))
        if full / len(funcs) >= 0.9:
            sig.append(("Type hints en el 100% de las funciones", 10, f"{full}/{len(funcs)} funciones totalmente anotadas"))

    # (e) frases típicas de asistentes
    text_pool = " ".join(t for _, t in comments) + " " + " ".join(
        (ast.get_docstring(d) or "") for d in defs)
    hits = AI_PHRASES.findall(text_pool)
    if len(hits) >= 3:
        sig.append(("Frases típicas de asistentes de IA", min(18, 5 + 2 * len(hits)),
                    ", ".join(sorted({h[0].lower() for h in hits})[:6])))
    if EMOJI.search(src):
        sig.append(("Emojis en el código/mensajes", 10, "se encontraron emojis (✅, ❌, 🚀 ...)"))

    # (f) nombres genéricos
    assigned = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
    if len(assigned) >= 10:
        gen = sum(1 for a in assigned if a in GENERIC)
        if gen / len(assigned) >= 0.25:
            sig.append(("Nombres de variables muy genéricos", 8, f"{gen}/{len(assigned)} asignaciones usan result/data/temp/item..."))

    # (g) try/except Exception as e + mensaje genérico
    generic_exc = 0
    for h in [n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler)]:
        if isinstance(h.type, ast.Name) and h.type.id == "Exception" and h.name:
            seg = ast.dump(h)
            if "Error" in seg or "error" in seg:
                generic_exc += 1
    if generic_exc >= 2:
        sig.append(("Patrón repetido 'except Exception as e' + mensaje de error", 8, f"{generic_exc} bloques idénticos"))

    # (h) bloque de demo/ejemplo al final
    if re.search(r"if __name__ == ['\"]__main__['\"]", src) and re.search(r"(example|ejemplo|demo|test(ing)?)", src, re.I):
        sig.append(("Bloque 'Example usage' dentro de __main__", 6, "demo autoexplicativa al final del archivo"))

    # (i) formato extremadamente regular
    lens = [len(l) for l in code_lines]
    if len(lens) >= 30 and statistics.pstdev(lens) < 18 and max(lens) <= 100 and re.search(r"^\s*$", src, re.M):
        sig.append(("Formato extremadamente uniforme (PEP 8 perfecto)", 4, f"desv. estándar de longitud de línea {statistics.pstdev(lens):.1f}"))

    # --- señales HUMANAS (restan) ---
    human = []
    commented = sum(1 for _, t in comments if looks_like_code(t))
    if commented:
        human.append(("Código comentado/abandonado", -10, f"{commented} línea(s)"))
    todo = sum(1 for _, t in comments if re.search(r"\b(TODO|FIXME|HACK|XXX)\b", t))
    if todo:
        human.append(("Marcadores TODO/FIXME", -6, f"{todo} marcador(es)"))
    short = sum(1 for a in assigned if a in HUMAN_SHORT)
    if short >= 2:
        human.append(("Nombres crípticos (a, b, aux, tmp...)", -8, f"{short} usos"))
    styles = set()
    for n in set(assigned) | {f.name for f in funcs}:
        if re.match(r"^[a-z]+[A-Z]", n):
            styles.add("camel")
        elif "_" in n.strip("_"):
            styles.add("snake")
    if len(styles) > 1:
        human.append(("Estilos de nombres mezclados (camelCase + snake_case)", -10, "inconsistencia típica de código humano"))
    if re.search(r"print\(['\"]?(aqui|aquí|hola|here|debug|llegue|entro)", src, re.I):
        human.append(("Prints de depuración", -8, "print('aqui'), print('debug')..."))
    if funcs and sum(1 for f in funcs if ast.get_docstring(f)) / len(funcs) < 0.3 and len(funcs) >= 4:
        human.append(("Pocas funciones documentadas", -6, "documentación irregular"))

    score = sum(p for _, p, _ in sig) + sum(p for _, p, _ in human)
    score = max(0, min(100, score))
    metrics = {"lineas_codigo": n_code, "comentarios": len(comments), "funciones": len(funcs), "clases": len(classes)}
    return score, sig + human, metrics


def ai_verdict(score):
    if score >= 55:
        return "ALTA probabilidad de código generado con IA"
    if score >= 30:
        return "POSIBLE uso de IA (código mixto o asistido)"
    return "BAJA probabilidad: parece escrito por una persona"


# --------------------------------------------------------------------------
# Orquestación y reportes
# --------------------------------------------------------------------------
def audit(root: Path):
    files = collect_files(root)
    base = root if root.is_dir() else root.parent
    sources, findings, ai_files = {}, [], {}
    for f in files:
        rel = str(f.relative_to(base)) if f != base else f.name
        try:
            src = f.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            findings.append(Finding("ERROR", "alta", rel, 0, "E000-lectura", f"No se pudo leer el archivo: {e}"))
            continue
        sources[rel] = src
        try:
            tree = ast.parse(src)
        except SyntaxError as e:
            findings.append(Finding("ERROR", "alta", rel, e.lineno or 0, "E000-sintaxis",
                                    f"Error de sintaxis: {e.msg}. El archivo no se puede ejecutar."))
            continue
        findings += check_errors(tree, src, rel)
        findings += check_practices(tree, src, rel)
        score, signals, metrics = ai_analyze(src, tree)
        ai_files[rel] = {"score": score, "signals": signals, "metrics": metrics}
    findings += check_duplicates(sources)

    total_lines = sum(v["metrics"]["lineas_codigo"] for v in ai_files.values()) or 1
    proj = sum(v["score"] * v["metrics"]["lineas_codigo"] for v in ai_files.values()) / total_lines if ai_files else 0
    findings.sort(key=lambda x: (SEV_ORDER[x.severity], x.file, x.line))
    return {"root": str(root), "files": len(files), "lines": sum(len(s.splitlines()) for s in sources.values()),
            "ai_score": round(proj), "ai_verdict": ai_verdict(proj), "ai_files": ai_files, "findings": findings}


def print_report(r):
    line = "=" * 78
    print(f"\n{line}\n  AUDITORÍA DE CÓDIGO  -  {r['root']}\n  {r['files']} archivo(s), {r['lines']} líneas\n{line}")
    print(f"\n[1] ¿CÓDIGO GENERADO CON IA?\n    Puntaje del proyecto: {r['ai_score']}/100  ->  {r['ai_verdict']}")
    for f, d in sorted(r["ai_files"].items(), key=lambda x: -x[1]["score"]):
        print(f"\n    - {f}: {d['score']}/100 ({ai_verdict(d['score'])})")
        for name, pts, ev in d["signals"]:
            print(f"        {pts:+d}  {name}  [{ev}]")
    print("    * Es una estimación heurística (probabilística), no una prueba concluyente.")
    for cat, title in (("ERROR", "[2] ERRORES DETECTADOS"), ("MALA_PRACTICA", "[3] MALAS PRÁCTICAS DETECTADAS")):
        items = [f for f in r["findings"] if f.category == cat]
        c = Counter(f.severity for f in items)
        print(f"\n{title}  (alta={c['alta']}, media={c['media']}, baja={c['baja']})")
        for f in items:
            print(f"    [{f.severity.upper():5}] {f.file}:{f.line}  {f.rule}\n            {f.message}")
        if not items:
            print("    Sin hallazgos.")
    print()


def html_report(r):
    e = html.escape
    sev_color = {"alta": "#c0392b", "media": "#e67e22", "baja": "#7f8c8d"}
    out = ["<html><head><meta charset='utf-8'><title>Informe de auditoría</title><style>"
           "body{font-family:Segoe UI,Arial;margin:30px;color:#222}h1{border-bottom:3px solid #2c3e50}"
           "table{border-collapse:collapse;width:100%;margin:10px 0}td,th{border:1px solid #ccc;padding:6px;font-size:13px}"
           "th{background:#2c3e50;color:#fff}.b{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px}"
           ".s{font-size:42px;font-weight:bold}</style></head><body>",
           f"<h1>Informe de auditoría de código</h1><p>{e(r['root'])} — {r['files']} archivos, {r['lines']} líneas</p>",
           f"<h2>1. ¿Código generado con IA?</h2><div class='s'>{r['ai_score']}/100</div><p><b>{e(r['ai_verdict'])}</b></p>"
           "<table><tr><th>Archivo</th><th>Puntaje</th><th>Señales</th></tr>"]
    for f, d in sorted(r["ai_files"].items(), key=lambda x: -x[1]["score"]):
        sg = "<br>".join(f"{p:+d} {e(n)} <i>({e(ev)})</i>" for n, p, ev in d["signals"])
        out.append(f"<tr><td>{e(f)}</td><td>{d['score']}</td><td>{sg}</td></tr>")
    out.append("</table><p><i>Estimación heurística, no prueba concluyente.</i></p>")
    for cat, title in (("ERROR", "2. Errores"), ("MALA_PRACTICA", "3. Malas prácticas")):
        items = [f for f in r["findings"] if f.category == cat]
        out.append(f"<h2>{title} ({len(items)})</h2><table><tr><th>Sev.</th><th>Archivo</th><th>Línea</th><th>Regla</th><th>Descripción</th></tr>")
        for f in items:
            out.append(f"<tr><td><span class='b' style='background:{sev_color[f.severity]}'>{f.severity}</span></td>"
                       f"<td>{e(f.file)}</td><td>{f.line}</td><td>{e(f.rule)}</td><td>{e(f.message)}</td></tr>")
        out.append("</table>")
    out.append("</body></html>")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Auditor de código Python: IA, errores y malas prácticas.")
    ap.add_argument("ruta", help="Archivo .py o carpeta del proyecto")
    ap.add_argument("--json", help="Guardar resultado en JSON")
    ap.add_argument("--html", help="Guardar informe HTML")
    a = ap.parse_args()
    root = Path(a.ruta)
    if not root.exists():
        sys.exit(f"No existe la ruta: {root}")
    r = audit(root)
    print_report(r)
    if a.json:
        Path(a.json).write_text(json.dumps({**r, "findings": [asdict(f) for f in r["findings"]]},
                                           ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON guardado en {a.json}")
    if a.html:
        Path(a.html).write_text(html_report(r), encoding="utf-8")
        print(f"HTML guardado en {a.html}")


if __name__ == "__main__":
    main()
