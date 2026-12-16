from __future__ import annotations

import html
import json


def render_dashboard(status: dict) -> str:
    def items(values, render):
        return "".join(f"<li>{render(v)}</li>" for v in values) or "<li>Nenhum registro.</li>"

    projects = items(status["projects"], lambda p: html.escape(f"{p['name']} — {p['repository']} ({p['authorized_branch']})"))
    agents = items(status["agents"], lambda a: html.escape(f"{a['name']}: {a['responsibility']}"))
    events = items(status["recent_events"], lambda e: html.escape(f"[{e['level']}] {e['message']}"))
    reports = items(status["reports"], lambda r: html.escape(f"#{r['id']} {r['title']}"))
    tasks = html.escape(json.dumps(status["tasks_by_status"], ensure_ascii=False))
    approvals = html.escape(json.dumps(status["approvals_by_status"], ensure_ascii=False))
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lume Fábrica — Painel</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;line-height:1.5;background:#10131a;color:#eef1f6}}
section{{background:#1a1f2b;border:1px solid #30384a;border-radius:16px;padding:1rem 1.25rem;margin:1rem 0}}
h1,h2{{margin:.2rem 0}} code{{color:#9fd0ff}}
</style></head><body>
<h1>Lume Fábrica</h1><p>Painel de controle da fábrica autônoma de desenvolvimento.</p>
<section><h2>Projetos cadastrados</h2><ul>{projects}</ul></section>
<section><h2>Agentes</h2><ul>{agents}</ul></section>
<section><h2>Tarefas</h2><code>{tasks}</code></section>
<section><h2>Aprovações pendentes</h2><code>{approvals}</code></section>
<section><h2>Relatórios</h2><ul>{reports}</ul></section>
<section><h2>Eventos recentes</h2><ul>{events}</ul></section>
</body></html>
"""
