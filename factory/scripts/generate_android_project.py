#!/usr/bin/env python3
"""Generate a minimal, dependency-light Android Kotlin starter project."""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{1,47}$")
PACKAGE_ID = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,5}$")
TOKENS = {
    "__APPLICATION_ID__", "__APP_NAME__", "__PROJECT_ID__", "__MIN_SDK__", "__TARGET_SDK__",
    "__PACKAGE_PATH__",
}


class GenerationError(Exception):
    pass


def load_manifest(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GenerationError(f"Manifesto inválido: {exc}") from exc
    if not isinstance(data, dict):
        raise GenerationError("Manifesto deve ser um objeto JSON")
    if not isinstance(data.get("project_id"), str) or not PROJECT_ID.fullmatch(data["project_id"]):
        raise GenerationError("project_id inválido")
    if not isinstance(data.get("application_id"), str) or not PACKAGE_ID.fullmatch(data["application_id"]):
        raise GenerationError("application_id inválido")
    name = data.get("display_name")
    if not isinstance(name, str) or not name.strip() or len(name) > 48:
        raise GenerationError("display_name deve ter 1-48 caracteres")
    for key in ("min_sdk", "target_sdk"):
        if type(data.get(key)) is not int:
            raise GenerationError(f"{key} deve ser inteiro")
    if data["min_sdk"] < 21 or data["target_sdk"] < data["min_sdk"]:
        raise GenerationError("faixa de SDK inválida")
    return data


def render_template(template: str, values: dict[str, str]) -> str:
    for token in TOKENS:
        if token not in values:
            raise GenerationError(f"Token ausente: {token}")
    result = template
    for token, value in values.items():
        result = result.replace(token, value)
    if re.search(r"__[A-Z0-9_]+__", result):
        raise GenerationError("Template contém token não resolvido")
    return result


def generate(manifest_path: Path, template_root: Path, output_root: Path) -> Path:
    data = load_manifest(manifest_path)
    project_id = data["project_id"]
    app_id = data["application_id"]
    package_path = app_id.replace(".", "/")
    values = {
        "__APPLICATION_ID__": app_id,
        "__APP_NAME__": escape(data["display_name"], {'"': "&quot;", "'": "&apos;"}),
        "__PROJECT_ID__": project_id,
        "__MIN_SDK__": str(data["min_sdk"]),
        "__TARGET_SDK__": str(data["target_sdk"]),
        "__PACKAGE_PATH__": package_path,
    }
    destination = output_root / project_id
    if destination.exists():
        raise GenerationError(f"Destino já existe; não será sobrescrito: {destination}")
    if not template_root.is_dir():
        raise GenerationError(f"Template não encontrado: {template_root}")
    files = [p for p in template_root.rglob("*") if p.is_file()]
    if not files:
        raise GenerationError("Template vazio")
    # Render every file before creating the destination, so a bad template leaves no partial project.
    rendered = []
    for source in files:
        relative = source.relative_to(template_root)
        rel_text = str(relative).replace("__PACKAGE_PATH__", package_path)
        target_rel = Path(rel_text)
        if target_rel.is_absolute() or ".." in target_rel.parts:
            raise GenerationError("Caminho de template inseguro")
        rendered.append((target_rel, render_template(source.read_text(encoding="utf-8"), values)))
    destination.mkdir(parents=True)
    try:
        for relative, content in rendered:
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
    except Exception:
        # Remove only the newly created destination, never a pre-existing path.
        import shutil
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return destination


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gerador de projeto Android Kotlin da Fábrica Lume")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--template", type=Path, default=Path("factory/templates/android-kotlin"))
    parser.add_argument("--output", type=Path, default=Path("factory/generated"))
    args = parser.parse_args(argv)
    try:
        print(generate(args.manifest, args.template, args.output))
        return 0
    except GenerationError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
