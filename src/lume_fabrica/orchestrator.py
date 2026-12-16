from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .models import Project, Task
from .security import assert_branch_writable, scan_path_for_secrets
from .store import Store

CYCLE = (
    ("architecture", "analyze", "Analisar estrutura e código existente"),
    ("diagnostics", "diagnose", "Identificar erros, avisos e funcionalidades incompletas"),
    ("orchestrator", "plan", "Criar plano de desenvolvimento"),
    ("security", "security-audit", "Auditar segurança e segredos"),
    ("tests", "test-plan", "Preparar e validar estratégia de testes"),
    ("build-release", "build-plan", "Preparar compilação APK Debug e SHA-256"),
    ("documentation", "report", "Produzir relatório técnico com evidências"),
)


def analyze_project_path(root: Path) -> dict:
    """Read-only analysis. Never modifies the target project."""
    if not root.exists():
        return {"exists": False, "path": str(root), "files": 0}
    ignored = {".git", ".gradle", "build", "node_modules", "__pycache__"}
    extensions: Counter[str] = Counter()
    markers: list[str] = []
    files = 0
    for path in root.rglob("*"):
        if any(part in ignored for part in path.parts) or not path.is_file():
            continue
        files += 1
        extensions[path.suffix.lower() or "(sem extensão)"] += 1
        if path.name in {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
                         "AndroidManifest.xml", "gradlew", "pyproject.toml"}:
            markers.append(str(path.relative_to(root)))
    return {
        "exists": True,
        "path": str(root),
        "files": files,
        "extensions": dict(extensions.most_common(20)),
        "android_markers": sorted(markers),
        "is_android": any("AndroidManifest" in m or "gradle" in m for m in markers),
    }


class Orchestrator:
    def __init__(self, store: Store):
        self.store = store

    def create_cycle(self, project: Project, *, cycle_id: str) -> list[int]:
        """Create the autonomous cycle as dependent, idempotent tasks.

        Phase 1 is deliberately read-only toward target projects: implementation,
        APK publication and protected-branch changes become approval-gated tasks
        in later phases, never silent side effects.
        """
        self.store.add_project(project)
        ids: list[int] = []
        previous: int | None = None
        for agent_id, kind, title in CYCLE:
            task_id = self.store.create_task(
                project_id=project.id,
                agent_id=agent_id,
                title=title,
                kind=kind,
                depends_on=[previous] if previous else [],
                payload={"repository": project.repository, "branch": project.authorized_branch},
                idempotency_key=f"{cycle_id}:{project.id}:{kind}",
            )
            ids.append(task_id)
            previous = task_id
        return ids

    def run_once(self) -> dict:
        self.store.recover_interrupted()
        task = self.store.claim_next_task()
        if task is None:
            return {"ran": False, "reason": "Nenhuma tarefa pronta (fila vazia ou dependências pendentes)."}
        try:
            result = self._execute(task)
        except Exception as exc:  # preserve evidence, retry up to the configured limit
            status = self.store.fail_task(task.id, f"{type(exc).__name__}: {exc}")
            return {"ran": True, "task_id": task.id, "status": status.value, "error": str(exc)}
        self.store.complete_task(task.id, result)
        return {"ran": True, "task_id": task.id, "status": "done", "result": result}

    def run_until_idle(self, *, max_steps: int = 100) -> list[dict]:
        results = []
        for _ in range(max_steps):
            result = self.run_once()
            if not result["ran"]:
                break
            results.append(result)
            if result.get("status") == "failed":
                break
        return results

    def _execute(self, task: Task) -> dict:
        project = self.store.get_project(task.project_id)
        root = Path(project.local_path).expanduser() if project.local_path else None

        if task.kind == "analyze":
            if root is None:
                return {"mode": "metadata-only", "repository": project.repository,
                        "branch": project.authorized_branch,
                        "note": "Sem caminho local; análise de código aguarda checkout autorizado."}
            return analyze_project_path(root)

        if task.kind == "diagnose":
            analysis = analyze_project_path(root) if root else {"exists": False}
            return {"analysis": analysis,
                    "findings": [] if analysis.get("exists") else ["Checkout local não disponível para diagnóstico."]}

        if task.kind == "plan":
            return {"steps": [title for _, _, title in CYCLE],
                    "implementation_branch": f"lume-fabrica/{project.id}",
                    "protected_branches": ["main", "PLAY"]}

        if task.kind == "security-audit":
            findings = scan_path_for_secrets(root) if root and root.exists() else []
            return {"secret_findings": findings, "finding_count": len(findings)}

        if task.kind == "test-plan":
            return {"unit": "JUnit", "instrumented": "Espresso", "lint": "Android Lint",
                    "static_analysis": "Detekt", "command": project.test_command or "(configurar por projeto)"}

        if task.kind == "build-plan":
            # Planning only in Phase 1: no APK is built or published automatically.
            assert_branch_writable(f"lume-fabrica/{project.id}")
            return {"command": project.build_command or "./gradlew assembleDebug",
                    "artifact": "APK Debug", "integrity": "SHA-256",
                    "publish_automatically": False}

        if task.kind == "report":
            status = self.store.status()
            body = "# Relatório do ciclo\n\n```json\n" + json.dumps(status, ensure_ascii=False, indent=2) + "\n```\n"
            report_id = self.store.add_report(project.id, f"Ciclo {project.name}", body)
            return {"report_id": report_id}

        raise ValueError(f"Tipo de tarefa desconhecido: {task.kind}")
