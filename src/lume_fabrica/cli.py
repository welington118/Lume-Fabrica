from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .dashboard import render_dashboard
from .models import Project
from .orchestrator import (Orchestrator, analyze_project_path,
                           audit_completeness)
from .security import redact_text, scan_path_for_secrets, sha256_file
from .store import Store


def _redacted(value):
    # Saída da CLI é evidência compartilhável (log/relatório): status já
    # redigia, mas approvals/add-project/init/sha256 imprimiam texto livre
    # cru (decided_by, reason, nome, caminho) — segredo colado vazava.
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {redact_text(str(k)): _redacted(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redacted(v) for v in value]
    return value


def _print(value) -> None:
    print(json.dumps(_redacted(value), ensure_ascii=False, indent=2,
                     allow_nan=False))


def _print_error(message: str) -> None:
    print(json.dumps({"error": redact_text(str(message))},
                     ensure_ascii=False), file=sys.stderr)


class _Parser(argparse.ArgumentParser):
    """Erro de uso tambem e saida compartilhavel: o argparse padrao ecoa
    o argumento invalido cru em stderr (ex.: --token=<segredo> colado,
    escolha/int invalido com segredo), vazando o que _print/_print_error
    redigem. Uso (sem entrada do usuario) sai como antes; a mensagem
    sai redigida e sem controle/ANSI, rc=2 como antes."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        safe = "".join(char if char >= " " or char == "\t" else "?"
                       for char in redact_text(str(message)))
        print(f"{self.prog}: error: {safe}", file=sys.stderr)
        raise SystemExit(2)


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("deve ser >= 1")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="lume-fabrica", description="Fábrica autônoma de desenvolvimento Android.")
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
    run.add_argument("--max-steps", type=_positive_int, default=100)

    audit = sub.add_parser("audit", help="Analisa uma pasta em leitura e procura segredos.")
    audit.add_argument("path")

    dash = sub.add_parser("dashboard", help="Gera o painel HTML a partir do estado atual.")
    dash.add_argument("--output", default="dashboard.html")

    sub.add_parser("approvals", help="Lista aprovações (pendentes e decididas).")
    for name, help_text in (("approve", "Aprova uma ação aguardando decisão."),
                            ("reject", "Rejeita: tarefa fica bloqueada."),
                            ("retry", "Pede nova tentativa com motivo (teto de retries).")):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("approval_id", type=int)
        cmd.add_argument("--by", required=True, help="Quem decidiu (obrigatório).")
        cmd.add_argument("--reason", default="", help="Motivo (obrigatório em reject/retry).")

    sha = sub.add_parser("sha256", help="Calcula o SHA-256 de um artefato.")
    sha.add_argument("path")

    backup = sub.add_parser(
        "backup",
        help="Snapshot consistente do banco (inclui WAL) p/ arquivo novo.")
    backup.add_argument("output", help="Destino novo; nunca sobrescreve.")

    restore = sub.add_parser(
        "restore",
        help="Restaura um backup p/ caminho novo (nunca por cima).")
    restore.add_argument("backup", help="Arquivo de backup válido.")
    restore.add_argument(
        "destination",
        help="Caminho novo, sem sidecars ao lado; aponte --db p/ ele.")
    restore.add_argument(
        "--sha256", default=None,
        help="SHA-256 esperado do backup; divergência recusa.")

    args = parser.parse_args(argv)
    if args.command == "restore":
        # Restaurar nao abre nem cria o banco de --db: o destino e um
        # caminho novo validado antes de existir; copiar por cima de
        # um .db com -wal velho ao lado ressuscitaria dados
        # pos-backup em silencio (sonda 2026-12-31).
        try:
            result = Store.restore_backup(
                args.backup, args.destination,
                expected_sha256=args.sha256)
        except (ValueError, OSError, sqlite3.Error) as exc:
            _print_error(str(exc))
            return 2
        _print({"restored": str(result["path"]),
                "backup": args.backup,
                "sha256": result["sha256"],
                "schema_version": result["schema_version"]})
        return 0
    if args.command in {"audit", "sha256"}:
        # Leitura pura nao pode depender do banco: antes, audit com o
        # banco padrao criava .lume-fabrica/fabrica.db dentro da pasta
        # auditada (e contava o proprio banco/wal/shm na analise), e
        # banco invalido bloqueava a auditoria com rc=2 sem JSON.
        try:
            if not str(args.path).strip():
                # Path("") vira "." e auditava o diretorio atual rc=0,
                # furando a validacao de raiz vazia de analyze/scan.
                raise ValueError(f"{args.command}: caminho vazio")
            root = Path(args.path)
            if args.command == "sha256":
                _print({"path": args.path, "sha256": sha256_file(root)})
                return 0
            # scanned=False distingue "não varrido" de "varrido e limpo";
            # findings sempre vem do scan (raiz nao-diretorio devolve
            # scan-error, nao [] fingindo consistente com o interno).
            scanned = root.is_dir()
            findings = scan_path_for_secrets(root)
            analysis = analyze_project_path(root)
            completeness = audit_completeness(analysis, findings,
                                              scanned=scanned)
            _print({"analysis": analysis,
                    "scanned": scanned,
                    **completeness,
                    "secret_findings": findings,
                    "finding_count": len(findings)})
            # rc=0 so com complete=True E zero findings: achado,
            # nao-varrido ou incompleto (erro/truncamento/limite/
            # ignorado/raiz symlink) nao passa verde no CI; JSON
            # continua impresso p/ evidencia, com os motivos.
            return 0 if completeness["complete"] and not findings else 1
        except (ValueError, OSError) as exc:
            _print_error(str(exc))
            return 2
    if args.command in {"status", "agents", "approvals", "run", "backup"}:
        # Relatorio/execucao/backup sobre banco ausente/vazio criava
        # um banco limpo e saia verde (restauracao parcial/truncada a
        # zero parecia fabrica nova sem tarefas). Criar e papel de
        # init/add-project/dashboard (gerador); approve/create-cycle
        # ja erram rc=2 sem estado. Estes exigem arquivo existente.
        db_path = Path(args.db)
        try:
            present = db_path.is_file() and db_path.stat().st_size > 0
        except OSError:
            present = False
        if not present:
            _print_error(
                f"Banco inacessível: {args.db} ausente ou vazio; "
                "rode init ou restaure um backup válido")
            return 2
    try:
        store = Store(args.db)
    except (OSError, ValueError, sqlite3.Error) as exc:
        # sqlite3.Error (arquivo nao-banco, diretorio, trava) nao e
        # OSError: sem isto vazava traceback rc=1 em vez de erro limpo.
        _print_error(f"Banco inacessível: {exc}")
        return 2
    try:
        orchestrator = Orchestrator(store)
        if args.command == "init":
            _print({"initialized": True, "db": str(Path(args.db)), "agents": store.status().get("agents_total", 0)})
        elif args.command == "status":
            _print(store.status())
        elif args.command == "agents":
            _print(store.status()["agents"])
        elif args.command == "add-project":
            project = Project(args.id, args.name, args.repository, args.branch,
                              args.path, args.test_command, args.build_command)
            store.add_project(project)
            _print(store.get_project(project.id.strip()).__dict__)
        elif args.command == "create-cycle":
            project = store.get_project(args.project)
            _print({"task_ids": orchestrator.create_cycle(project, cycle_id=args.cycle_id)})
        elif args.command == "run":
            _print(orchestrator.run_until_idle(max_steps=args.max_steps))
        elif args.command == "dashboard":
            output = Path(args.output)
            # Painel é HTML: sem esta guarda, --output apontando p/ o
            # próprio banco (ou qualquer arquivo) truncava o alvo e
            # gravava HTML por cima, rc=0. Symlink idem (alvo oculto).
            # Regerar um .html existente continua permitido.
            if output.suffix.casefold() not in {".html", ".htm"}:
                raise ValueError("dashboard: --output deve terminar em .html")
            if output.is_symlink():
                raise ValueError("dashboard: --output não pode ser symlink")
            db_path = Path(args.db)
            try:
                same = output.resolve() == db_path.resolve() or (
                    output.exists() and db_path.exists()
                    and output.samefile(db_path))
            except OSError:
                same = False
            if same:
                raise ValueError("dashboard: --output não pode ser o banco")
            output.write_text(render_dashboard(store.status()), encoding="utf-8")
            _print({"dashboard": str(output)})
        elif args.command == "backup":
            dest = store.backup_to(args.output)
            # Contagens do snapshot gravado, nao do banco vivo: escrita
            # concorrente entre o backup e o status fazia o relatorio
            # descrever um estado que o destino nao contem (sonda
            # backup-concorrencia 2026-12-31). Abrir o destino tambem
            # valida a copia como restauracao.
            restored = Store(dest)
            try:
                status = restored.status()
            finally:
                restored.close()
            _print({"backup": str(dest), "sha256": sha256_file(dest),
                    "tasks_by_status": status["tasks_by_status"],
                    "approvals_by_status": status["approvals_by_status"],
                    "task_completeness": status["task_completeness"]})
        elif args.command == "approvals":
            _print([{**a.__dict__, "status": a.status.value}
                    for a in store.list_approvals()])
        elif args.command in {"approve", "reject", "retry"}:
            approval = store.decide_approval(
                args.approval_id, args.command,
                decided_by=args.by, reason=args.reason)
            _print({**approval.__dict__, "status": approval.status.value,
                    "task_status": store.get_task(approval.task_id).status.value})
    except (KeyError, ValueError, OSError, sqlite3.Error) as exc:
        # Erro de uso/dado (projeto ou aprovacao inexistente, arquivo
        # ausente, validacao): mensagem limpa, sem traceback, rc=2.
        # PolicyError e RuntimeError e NAO entra aqui de proposito:
        # violacao de politica deve aparecer como falha dura.
        message = exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc)
        _print_error(str(message))
        return 2
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
