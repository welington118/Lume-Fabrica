from __future__ import annotations

import html
import json
import re

from .security import redact_text

# Painel é arquivo compartilhável gerado de texto livre (nome de projeto,
# evento, título de relatório): além de escapar HTML, redige segredo
# reconhecível, remove caracteres de controle e tem teto de tamanho —
# antes, segredo colado num evento saía cru no HTML, entrada malformada
# quebrava com traceback (KeyError/TypeError) e 20 eventos gigantes
# geravam HTML de megabytes sem aviso.
_MAX_ITEMS = 100
_MAX_TEXT = 500
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _text(value, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"dashboard: campo '{field}' deve ser texto")
    value = _CONTROL_RE.sub("", redact_text(value))
    if len(value) > _MAX_TEXT:
        value = value[:_MAX_TEXT] + "… [truncado]"
    return html.escape(value)


def _items(status: dict, key: str, fields: tuple[str, ...], render) -> str:
    values = status[key]
    if not isinstance(values, list):
        raise ValueError(f"dashboard: '{key}' deve ser lista")
    rendered = []
    for value in values[:_MAX_ITEMS]:
        if not isinstance(value, dict):
            raise ValueError(f"dashboard: item de '{key}' deve ser objeto")
        for field in fields:
            if field not in value:
                raise ValueError(f"dashboard: item de '{key}' sem '{field}'")
        rendered.append(f"<li>{render(value)}</li>")
    shown = min(len(values), _MAX_ITEMS)
    # Total do banco (status >= sonda 23:29): sem ele, lista cortada no
    # SQL (20) parecia completa. Total inválido/menor que a lista falha
    # fechado em vez de exibir contagem incoerente como evidência.
    total = status.get(f"{key}_total", len(values))
    if isinstance(total, bool) or not isinstance(total, int) \
            or total < len(values):
        raise ValueError(f"dashboard: '{key}_total' deve ser inteiro >= lista")
    if total > shown:
        rendered.append(
            f"<li>… e mais {total - shown} registro(s) não exibido(s) "
            f"(mostrando {shown} de {total}).</li>")
    return "".join(rendered) or "<li>Nenhum registro.</li>"


def _counts(status: dict, key: str) -> str:
    values = status[key]
    if not isinstance(values, dict) or len(values) > _MAX_ITEMS or any(
            not isinstance(k, str) or len(k) > _MAX_TEXT
            or isinstance(v, bool) or not isinstance(v, int) or v < 0
            for k, v in values.items()):
        raise ValueError(f"dashboard: '{key}' deve mapear texto p/ inteiro >= 0")
    # Chave também é texto livre: escapar HTML não redige segredo colado
    # como "status" adulterado — era o vazamento restante do painel.
    redacted: dict[str, int] = {}
    for k, v in values.items():
        rk = redact_text(k)
        redacted[rk] = redacted.get(rk, 0) + v
    return html.escape(json.dumps(redacted, ensure_ascii=False, allow_nan=False))


# Completude (sonda diagnose-complete 2026-12-31): o painel só mostrava
# tasks_by_status.done, então auditoria/diagnóstico incompleto, antigo ou
# adulterado parecia concluído limpo. Resumo ausente (status antigo) é
# "desconhecida", nunca limpa; resumo presente é validado fail-closed
# (soma, tipos, kinds/motivos conhecidos) sem ecoar valor culpado.
_COMPLETENESS_KINDS = ("analyze", "diagnose", "security-audit")
_KNOWN_REASONS = {
    "root-not-found", "scan-error", "root-symlink", "analysis-truncated",
    "extensions-truncated", "markers-truncated", "ignored-entries",
    "symlink-outside-root", "not-analyzed", "scan-truncated",
    "scan-truncated-file", "not-scanned", "complete-missing",
    "invalid-result",
}


def _completeness(status: dict) -> str:
    if "task_completeness" not in status:
        return ("<li>Completude desconhecida (status antigo, sem "
                "resumo): tarefa concluída não conta como limpa.</li>")
    summary = status["task_completeness"]
    if not isinstance(summary, dict) \
            or not set(summary) <= set(_COMPLETENESS_KINDS):
        raise ValueError("dashboard: 'task_completeness' inválido")
    lines = []
    for kind in _COMPLETENESS_KINDS:
        if kind not in summary:
            lines.append(
                f"<li>{kind}: completude desconhecida — não conta "
                "como limpa.</li>")
            continue
        entry = summary[kind]
        fields = ("done", "complete", "incomplete", "invalid")
        if not isinstance(entry, dict) or any(
                isinstance(entry.get(field), bool)
                or not isinstance(entry.get(field), int)
                or entry[field] < 0 for field in fields) \
                or entry["complete"] + entry["incomplete"] \
                + entry["invalid"] != entry["done"]:
            raise ValueError(
                f"dashboard: 'task_completeness.{kind}' inválido")
        reasons = entry.get("incomplete_reasons")
        if not isinstance(reasons, dict) or any(
                reason not in _KNOWN_REASONS
                or isinstance(count, bool)
                or not isinstance(count, int)
                or not 1 <= count <= entry["incomplete"] + entry["invalid"]
                for reason, count in reasons.items()) \
                or bool(reasons) != bool(
                    entry["incomplete"] + entry["invalid"]):
            raise ValueError(
                f"dashboard: 'task_completeness.{kind}' inválido")
        line = (f"{kind}: concluídas {entry['done']} (completas "
                f"{entry['complete']}, incompletas {entry['incomplete']}, "
                f"inválidas {entry['invalid']})")
        if reasons:
            line += " — motivos: " + html.escape(json.dumps(
                reasons, ensure_ascii=False, allow_nan=False))
        if entry["incomplete"] + entry["invalid"]:
            line += (" — Atenção: incompleta/inválida não conta "
                     "como limpa.")
        lines.append(f"<li>{line}</li>")
    return "".join(lines)


def render_dashboard(status: dict) -> str:
    if not isinstance(status, dict):
        raise ValueError("dashboard: status deve ser objeto")
    for key in ("projects", "agents", "recent_events", "reports",
                "tasks_by_status", "approvals_by_status"):
        if key not in status:
            raise ValueError(f"dashboard: status sem '{key}'")

    def report_id(report: dict) -> str:
        value = report["id"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("dashboard: 'reports.id' deve ser inteiro >= 1")
        return str(value)

    projects = _items(
        status, "projects", ("name", "repository", "authorized_branch"),
        lambda p: (f"{_text(p['name'], 'projects.name')} — "
                   f"{_text(p['repository'], 'projects.repository')} "
                   f"({_text(p['authorized_branch'], 'projects.authorized_branch')})"))
    agents = _items(
        status, "agents", ("name", "responsibility"),
        lambda a: (f"{_text(a['name'], 'agents.name')}: "
                   f"{_text(a['responsibility'], 'agents.responsibility')}"))
    events = _items(
        status, "recent_events", ("level", "message"),
        lambda e: (f"[{_text(e['level'], 'recent_events.level')}] "
                   f"{_text(e['message'], 'recent_events.message')}"))
    report_ids = [r.get("id") for r in status["reports"]
                  if isinstance(r, dict)]
    if len(report_ids) != len(set(map(repr, report_ids))):
        raise ValueError("dashboard: 'reports.id' duplicado")
    reports = _items(
        status, "reports", ("id", "title"),
        lambda r: f"#{report_id(r)} {_text(r['title'], 'reports.title')}")
    tasks = _counts(status, "tasks_by_status")
    approvals = _counts(status, "approvals_by_status")
    completeness = _completeness(status)
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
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
<section><h2>Completude (analyze/diagnose/security-audit)</h2>
<p>Completa = tudo inspecionado, não significa sem achados; concluída
incompleta/inválida não é auditoria limpa.</p><ul>{completeness}</ul></section>
<section><h2>Aprovações (por status)</h2><code>{approvals}</code></section>
<section><h2>Relatórios</h2><ul>{reports}</ul></section>
<section><h2>Eventos recentes</h2><ul>{events}</ul></section>
</body></html>
"""
