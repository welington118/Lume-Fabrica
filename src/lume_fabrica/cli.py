from __future__ import annotations

import argparse
import json
from pathlib import Path

from .dashboard import render_dashboard
from .models import Project
from .orchestrator import Orchestrator, analyze_project_path
from .security import scan_path_for_secrets, sha256_file
from .store import Store


def _print(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lume-fabrica", description="Fábrica autônoma de desenvolvimento Android.")
    parser.add_argument("--db", default=".lume-fabrica/fabrica.db", help="Banco SQLite da memória técnica.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Inicializa banco, agentes e estrutura local.")
    sub.add_parser("status", help="Mostra projetos, agentes, tarefas, aprovações e eventos.")
    sub.add_parser("agents", help="Lista os agentes especializados.")

    add = sub.add_parser("add-project", help="Cadastra um projeto sem modificar seu repositório.")
    add.add_argument("--id", required=True)
    add.add_argument("--name", required=True)
    add.add_argument("--repository", required=True, help="Ex.: welington118/Lume2-Launcher")
    add.add_argument("--branch", required=True, help="Branch autorizada para leitura/planejamento.")
    add.add_argument("--path", default="", help="Checkout local opcional, analisado somente em leitura.")
    add.add_argument("--test-command", default="")
    add.add_argument("--build-command", default="")

    cycle = sub.add_parser("create-cycle", help="Cria o ciclo autônomo como tarefas dependentes e idempotentes.")
    cycle.add_argument("--project", required=True)
    cycle.add_argument("--cycle-id", required=True)

    run = sub.add_parser("run", help="Executa tarefas prontas até a fila ficar ociosa.")
    run.add_argument("--max-steps", type=int, default=100)

    audit = sub.add_parser("audit", help="Analisa uma pasta em leitura e procura segredos.")
    audit.add_argument("path")

    dash = sub.add_parser("dashboard", help="Gera o painel HTML a partir do estado atual.")
    dash.add_argument("--output", default="dashboard.html")

    sha = sub.add_parser("sha256", help="Calcula o SHA-256 de um artefato.")
    sha.add_argument("path")

    args = parser.parse_args(argv)
    store = Store(args.db)
    try:
        orchestrator = Orchestrator(store)
        if args.command == "init":
            _print({"initialized": True, "db": str(Path(args.db)), "agents": len(store.status()["agents"])})
        elif args.command == "status":
            _print(store.status())
        elif args.command == "agents":
            _print(store.status()["agents"])
        elif args.command == "add-project":
            project = Project(args.id, args.name, args.repository, args.branch,
                              args.path, args.test_command, args.build_command)
            store.add_project(project)
            _print(project.__dict__)
        elif args.command == "create-cycle":
            project = store.get_project(args.project)
            _print({"task_ids": orchestrator.create_cycle(project, cycle_id=args.cycle_id)})
        elif args.command == "run":
            _print(orchestrator.run_until_idle(max_steps=args.max_steps))
        elif args.command == "audit":
            root = Path(args.path)
            _print({"analysis": analyze_project_path(root),
                    "secret_findings": scan_path_for_secrets(root) if root.exists() else []})
        elif args.command == "dashboard":
            output = Path(args.output)
            output.write_text(render_dashboard(store.status()), encoding="utf-8")
            _print({"dashboard": str(output)})
        elif args.command == "sha256":
            _print({"path": args.path, "sha256": sha256_file(Path(args.path))})
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
