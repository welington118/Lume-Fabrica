from __future__ import annotations

import json
import os
import stat
from collections import Counter
from pathlib import Path

from .agents import AGENTS_BY_ID
from .models import Project, Task
from .retrying import (RetryBudgetExhaustedError, RetryPolicy,
                       call_with_retry)
from .security import assert_branch_writable, redact_text, scan_path_for_secrets
from .store import Store, StoreBusyError, TaskOwnershipLostError

CYCLE = (
    ("architecture", "analyze", "Analisar estrutura e código existente"),
    ("diagnostics", "diagnose", "Identificar erros, avisos e funcionalidades incompletas"),
    ("orchestrator", "plan", "Criar plano de desenvolvimento"),
    ("security", "security-audit", "Auditar segurança e segredos"),
    ("tests", "test-plan", "Preparar e validar estratégia de testes"),
    ("build-release", "build-plan", "Preparar compilação APK Debug e SHA-256"),
    ("documentation", "report", "Produzir relatório técnico com evidências"),
)


_MARKER_NAMES = {"build.gradle", "build.gradle.kts", "settings.gradle",
                 "settings.gradle.kts", "AndroidManifest.xml", "gradlew",
                 "pyproject.toml"}


def analyze_project_path(root: Path, *, max_files: int = 10_000) -> dict:
    """Read-only analysis. Never modifies the target project.

    Ignora por segmento RELATIVO à raiz (antes: caminho absoluto — projeto
    sob uma pasta "build" era analisado como vazio), não conta symlink que
    aponta p/ fora da raiz e nunca trunca em silêncio: acima de max_files
    o resultado traz "truncated": True. Travessia iterativa com os.scandir
    (sonda cli-audit 2026-12-31): rglob materializava a arvore inteira,
    engolia erro de leitura de diretorio e o resolve() de loop de symlink
    levantava RuntimeError cru (traceback na CLI, caminho com segredo em
    stderr, sem JSON). Contadores explicitos: "ignored_entries" (entrada
    ignorada, sem descer), "scan_errors" (ilegivel, loop/quebrado,
    nao-regular, raiz ausente) e "extensions_truncated" (teto de 20
    extensoes exibidas era corte silencioso, sem flag como marcadores).

    "complete" (sonda complete 2026-12-31): True so se tudo foi
    inspecionado e exibido sem corte. False, com codigos estaveis em
    "incomplete_reasons", em raiz ausente/symlink, erro de leitura,
    truncamento (arquivos/extensoes/marcadores), entrada ignorada por
    politica (conteudo nao inspecionado) e symlink p/ fora da raiz.
    Symlink interno p/ diretorio nao incompleta: o conteudo conta
    pelo caminho real. Raiz arquivo unico pode ter complete=True
    aqui (foi contado); quem nao varreu segredo e a auditoria, que
    combina esta analise com o scan (ver audit_completeness).
    """
    if isinstance(max_files, bool) or not isinstance(max_files, int) \
            or not 1 <= max_files <= 1_000_000:
        # Antes: 0/negativo truncava em silêncio, True/1.5 viravam teto
        # implícito e texto vazava TypeError cru de comparação.
        raise ValueError("max_files deve ser inteiro entre 1 e 1000000")
    if not isinstance(root, (str, Path)) or not str(root).strip():
        raise ValueError("root deve ser caminho não vazio")
    root = Path(root)
    ignored = {".git", ".gradle", "build", "node_modules", "__pycache__"}
    extensions: Counter[str] = Counter()
    markers: list[str] = []
    files = 0
    symlinks_skipped = 0
    symlinks_skipped_outside = 0
    root_symlink = root.is_symlink()
    ignored_entries = 0
    benign_ignored_entries = 0
    scan_errors = 0
    truncated = False

    def result(exists: bool) -> dict:
        reasons: list[str] = []
        if not exists:
            reasons.append("root-not-found")
        elif scan_errors:
            reasons.append("scan-error")
        if root_symlink:
            # Fronteira: o alvo foi inspecionado, mas a identidade do
            # caminho auditado e um link; nao fingir equivalencia.
            reasons.append("root-symlink")
        if truncated:
            reasons.append("analysis-truncated")
        if len(extensions) > 20:
            reasons.append("extensions-truncated")
        if len(markers) > 100:
            reasons.append("markers-truncated")
        if ignored_entries:
            reasons.append("ignored-entries")
        if symlinks_skipped_outside:
            reasons.append("symlink-outside-root")
        reasons.sort()
        return {
            "complete": not reasons,
            "incomplete_reasons": reasons,
            "root_symlink": root_symlink,
            "exists": exists,
            # Caminho é texto livre gravado como evidência: segmento com
            # segredo colado não pode sair cru no resultado/status.
            "path": redact_text(str(root)),
            "files": files,
            "extensions": dict(sorted(
                extensions.items(),
                key=lambda item: (-item[1], item[0]))[:20]),
            "extensions_truncated": len(extensions) > 20,
            "extensions_total": len(extensions),
            # Teto de marcadores: monorepo com milhares de build.gradle
            # não pode gerar evidência ilimitada; corte é explícito.
            "android_markers": sorted(markers)[:100],
            "android_markers_truncated": len(markers) > 100,
            "is_android": any("AndroidManifest" in m or "gradle" in m
                              for m in markers),
            "truncated": truncated,
            "symlinks_skipped": symlinks_skipped,
            "symlinks_skipped_outside": symlinks_skipped_outside,
            "ignored_entries": ignored_entries,
            "benign_ignored_entries": benign_ignored_entries,
            "scan_errors": scan_errors,
        }

    def count_file(path: Path, relative: Path) -> bool:
        """Conta um arquivo; False se o teto foi atingido (parar)."""
        nonlocal files, truncated
        if files >= max_files:
            truncated = True
            return False
        files += 1
        extensions[redact_text(path.suffix.lower())
                   or "(sem extensão)"] += 1
        if path.name in _MARKER_NAMES:
            markers.append(redact_text(str(relative)))
        return True

    if not root.exists():
        scan_errors = 1
        return result(False)
    try:
        root_resolved = root.resolve()
    except (OSError, RuntimeError):
        root_resolved = root
    if not root.is_dir():
        # Raiz arquivo conta como 1; fifo/device nao e analisavel e
        # nao pode parecer pasta vazia limpa.
        if root.is_file():
            count_file(root, Path(root.name))
        else:
            scan_errors += 1
        return result(True)

    # Pilha explicita (profundidade nao depende de recursao), nomes
    # ordenados por nivel: ordem deterministica.
    stack: list[tuple[Path, object]] = [(root, None)]
    while stack and not truncated:
        dir_path, names = stack[-1]
        if names is None:
            try:
                with os.scandir(dir_path) as entries:
                    names = iter(sorted(entry.name for entry in entries))
            except OSError:
                scan_errors += 1
                stack.pop()
                continue
            stack[-1] = (dir_path, names)
        try:
            name = next(names)  # type: ignore[arg-type]
        except StopIteration:
            stack.pop()
            continue
        path = dir_path / name
        relative = path.relative_to(root)
        if name in ignored:
            # Artefatos do proprio checkout/CI nao incompletam
            # (opcao (a) ignored-entries): .git so na raiz e
            # __pycache__ em qualquer nivel contam a parte, sem
            # descer. .git aninhado, build, node_modules e
            # .gradle seguem ignored-entries (incompleto).
            if name == "__pycache__" or (
                    name == ".git" and relative.parent == Path(".")):
                benign_ignored_entries += 1
            else:
                ignored_entries += 1
            continue
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            scan_errors += 1
            continue
        if stat.S_ISLNK(mode):
            try:
                target = path.resolve()
            except (OSError, RuntimeError):
                # Loop de symlink: RuntimeError, nao OSError.
                scan_errors += 1
                continue
            if not target.is_relative_to(root_resolved):
                symlinks_skipped += 1
                symlinks_skipped_outside += 1
                continue
            if not path.exists():
                scan_errors += 1  # quebrado: alvo nunca analisado
                continue
            if path.is_file():
                count_file(path, relative)
            elif path.is_dir():
                # Link p/ diretorio interno: conteudo conta pelo
                # caminho real, sem duplicar nem ciclar.
                symlinks_skipped += 1
            else:
                scan_errors += 1
        elif stat.S_ISDIR(mode):
            stack.append((path, None))
        elif stat.S_ISREG(mode):
            count_file(path, relative)
        else:
            scan_errors += 1  # fifo/device/socket: nao analisado
    return result(True)


# Kinds de finding que significam "parte nao inspecionada" (os demais
# sao achado sobre conteudo inspecionado: complete pode ser True).
_INCOMPLETE_FINDING_KINDS = {
    "scan-error", "scan-truncated", "scan-truncated-file",
    "symlink-outside-root",
}


def audit_completeness(analysis: dict, findings: list[dict], *,
                       scanned: bool) -> dict:
    """complete da auditoria = analise completa E scan completo.

    scanned=True nao e completo (scan pode truncar no limite), e
    complete=True nao e limpo (segredo achado com tudo inspecionado
    segue complete, com finding). Motivos sao a uniao ordenada dos
    da analise com os kinds de nao-inspecao do scan; nao varrido
    (raiz nao-diretorio/sem checkout) e "not-scanned".
    """
    reasons = set(analysis.get("incomplete_reasons") or [])
    if not scanned:
        reasons.add("not-scanned")
    for finding in findings:
        kind = finding.get("kind") if isinstance(finding, dict) else None
        if kind in _INCOMPLETE_FINDING_KINDS:
            reasons.add(kind)
    ordered = sorted(reasons)
    return {"complete": not ordered, "incomplete_reasons": ordered}


class Orchestrator:
    def __init__(self, store: Store, *, retry_policy=None,
                 retry_sleep=None, retry_rng=None, is_cancelled=None,
                 transient_delay_seconds: int = 5):
        """Retry so p/ operacao idempotente/fenced do Store sob
        StoreBusyError (sonda retry-backoff 2026-12-31): recover,
        claim, complete/fail com expected_attempts, leituras e
        add_report com chave. _execute nunca e repetido (efeito pode
        nao ser idempotente); busy esgotado dentro dele libera o
        claim sem consumir tentativa (release_claim). sleep/rng/
        cancelamento injetaveis p/ teste deterministico."""
        self.store = store
        self.retry_policy = retry_policy if retry_policy is not None \
            else RetryPolicy()
        if not isinstance(self.retry_policy, RetryPolicy):
            raise ValueError("retry_policy deve ser RetryPolicy")
        self._retry_sleep = retry_sleep
        self._retry_rng = retry_rng
        self._is_cancelled = is_cancelled
        if isinstance(transient_delay_seconds, bool) \
                or not isinstance(transient_delay_seconds, int) \
                or not 0 <= transient_delay_seconds <= 3600:
            raise ValueError(
                "transient_delay_seconds deve ser inteiro entre 0 e 3600")
        self.transient_delay_seconds = transient_delay_seconds

    def _store_call(self, fn):
        kwargs = {"idempotent": True, "policy": self.retry_policy,
                  "is_cancelled": self._is_cancelled}
        if self._retry_sleep is not None:
            kwargs["sleep"] = self._retry_sleep
        if self._retry_rng is not None:
            kwargs["rng"] = self._retry_rng
        return call_with_retry(fn, **kwargs)

    def create_cycle(self, project: Project, *, cycle_id: str) -> list[int]:
        """Create the autonomous cycle as dependent, idempotent tasks.

        Phase 1 is deliberately read-only toward target projects: implementation,
        APK publication and protected-branch changes become approval-gated tasks
        in later phases, never silent side effects.
        """
        if not isinstance(cycle_id, str) or not cycle_id.strip() \
                or len(cycle_id.strip()) > 100:
            raise ValueError("cycle_id vazio ou maior que 100 caracteres")
        cycle_id = cycle_id.strip()
        self.store.add_project(project)
        # add_project normaliza (strip) ao gravar; usar o cadastro gravado,
        # senão id/repository com espaços nas pontas quebravam create_task
        # com KeyError DEPOIS de o projeto já ter sido inserido.
        project = self.store.get_project(project.id.strip())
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
        # Busy esgotado em recover/claim: nada foi reivindicado nem
        # consumido; devolver store_busy tipado em vez de propagar e
        # matar a drenagem/CLI. Cancelamento propaga (pedido do dono).
        try:
            self._store_call(self.store.recover_interrupted)
            task = self._store_call(self.store.claim_next_task)
        except RetryBudgetExhaustedError as exc:
            return {"ran": False, "status": "store_busy",
                    "reason": "Banco ocupado alem do orcamento de retry; "
                              "nenhuma tarefa reivindicada.",
                    "error": redact_text(str(exc))}
        if task is None:
            return {"ran": False, "reason": "Nenhuma tarefa pronta (fila vazia ou dependências pendentes)."}
        try:
            result = self._execute(task)
        except (StoreBusyError, RetryBudgetExhaustedError) as exc:
            # Transitorio do Store dentro da execucao (leitura ou
            # add_report com chave, ja com retry interno esgotado):
            # nao e falha da tarefa. Liberar o claim sem consumir a
            # tentativa; se nem liberar der, tarefa fica 'running'
            # (honesto) p/ recover, sem fingir pending/failed.
            error = redact_text(f"StoreBusyError: {exc}")
            try:
                status = self._store_call(lambda: self.store.release_claim(
                    task.id, f"Transitorio do banco: {error}",
                    expected_attempts=task.attempts,
                    expected_generation=getattr(
                        task, "claim_generation", None),
                    delay_seconds=self.transient_delay_seconds))
            except TaskOwnershipLostError as lost:
                return {"ran": True, "task_id": task.id,
                        "status": "ownership_lost",
                        "error": redact_text(str(lost))}
            except RetryBudgetExhaustedError:
                return {"ran": True, "task_id": task.id,
                        "status": "store_busy", "error": error}
            return {"ran": True, "task_id": task.id,
                    "status": status.value, "transient": "store_busy",
                    "error": error}
        except Exception as exc:  # preserve evidence, retry up to the configured limit
            # Mensagem de exceção pode embutir caminho/comando com segredo;
            # evidência de falha também é artefato compartilhável.
            error = redact_text(f"{type(exc).__name__}: {exc}")
            return self._fail(task, error)
        try:
            # Fencing repetido a cada tentativa: se a posse mudou
            # durante o backoff, OwnershipLost (nao retryable) recusa.
            self._store_call(lambda: self.store.complete_task(
                task.id, result, expected_attempts=task.attempts,
                expected_generation=getattr(
                    task, "claim_generation", None)))
        except TaskOwnershipLostError as lost:
            return {"ran": True, "task_id": task.id,
                    "status": "ownership_lost",
                    "error": redact_text(str(lost))}
        except RetryBudgetExhaustedError as exc:
            # Resultado executado mas nao gravado: nao falhar a
            # tarefa (consumiria tentativa e reexecutaria efeito);
            # fica 'running' p/ recover/fencing decidir.
            return {"ran": True, "task_id": task.id,
                    "status": "store_busy",
                    "error": redact_text(str(exc))}
        except ValueError as exc:
            # Result recusado na gravacao (ex.: acima do teto) nao pode
            # propagar e deixar a tarefa 'running' ate o recover de
            # 60 min nem parar a drenagem das demais (sonda idle F):
            # registrar como falha da tentativa, com retry limitado.
            error = redact_text(f"Resultado recusado: {type(exc).__name__}: {exc}")
            return self._fail(task, error)
        return {"ran": True, "task_id": task.id, "status": "done", "result": result}

    def _fail(self, task: Task, error: str) -> dict:
        try:
            status = self._store_call(lambda: self.store.fail_task(
                task.id, error, expected_attempts=task.attempts,
                expected_generation=getattr(
                    task, "claim_generation", None)))
        except TaskOwnershipLostError as lost:
            # Outro worker reivindicou a tarefa (recover durante a
            # execucao): nao falhar a tentativa dele nem fingir sucesso.
            return {"ran": True, "task_id": task.id,
                    "status": "ownership_lost",
                    "error": redact_text(str(lost))}
        except RetryBudgetExhaustedError as exc:
            return {"ran": True, "task_id": task.id,
                    "status": "store_busy",
                    "error": redact_text(str(exc))}
        return {"ran": True, "task_id": task.id,
                "status": status.value, "error": error}

    def run_until_idle(self, *, max_steps: int = 100) -> list[dict]:
        """Drena ate nao haver tarefa reivindicavel ou max_steps.

        Contrato com varios workers (sonda idle A/B/E/G): um Store por
        thread/processo (conexao SQLite nao e compartilhavel); worker
        pode encerrar com [] enquanto outro executa a cabeca de uma
        cadeia dependente — idle aqui e "nada reivindicavel agora",
        nao "fila vazia"; fencing protege complete/fail do worker
        antigo, mas efeito colateral ja executado (ex.: relatorio
        gravado) pode duplicar se recover roubar tarefa viva lenta.
        Retorno truncado por max_steps nao se distingue de idle pelo
        tamanho da lista; conferir status() se isso importar.
        """
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) \
                or max_steps < 1:
            # 0/negativo devolvia [] silencioso, parecendo "fila vazia".
            raise ValueError("max_steps deve ser inteiro >= 1")
        results = []
        for _ in range(max_steps):
            if self._is_cancelled is not None and self._is_cancelled():
                break  # cancelamento entre passos: devolver o feito
            result = self.run_once()
            if not result["ran"]:
                break
            results.append(result)
            if result.get("status") == "store_busy":
                # Banco ocupado alem do orcamento: insistir queimaria
                # max_steps em loop quente contra a mesma trava.
                break
            # Falha terminal de uma tarefa NAO para a drenagem: antes o
            # break deixava tarefas boas independentes pending para
            # sempre com 1 worker (sonda idle C). Dependentes da que
            # falhou ja viram blocked no fail_task/claim; o limite e
            # max_steps e a fila sem reivindicaveis.
        return results

    def _execute(self, task: Task) -> dict:
        # Dono do kind conferido na execucao: tarefa de agente extra,
        # apagado ou trocado (documentation rodando security-audit)
        # executava igual, capabilities nunca eram consultadas (sonda
        # agentes 2026-12-31). Capabilities sao declaracao, nao
        # autorizacao; o mapa kind->agente do CYCLE e a regra.
        owner = {kind: agent for agent, kind, _ in CYCLE}.get(task.kind)
        if owner is None:
            raise ValueError(f"Tipo de tarefa desconhecido: {task.kind}")
        if task.agent_id not in AGENTS_BY_ID:
            raise ValueError(f"Agente nao canonico nao executa: {task.agent_id!r}")
        if task.agent_id != owner:
            raise ValueError(
                f"Tarefa {task.kind!r} pertence ao agente {owner!r}, "
                f"nao a {task.agent_id!r}")
        project = self._store_call(
            lambda: self.store.get_project(task.project_id))
        root = Path(project.local_path).expanduser() if project.local_path else None

        if task.kind == "analyze":
            if root is None:
                # Sem checkout nada foi analisado: complete=false no
                # topo, como security-audit sem varredura (sonda
                # diagnose-complete) — metadata-only não é análise limpa.
                return {"mode": "metadata-only", "complete": False,
                        "incomplete_reasons": ["not-analyzed"],
                        "repository": project.repository,
                        "branch": project.authorized_branch,
                        "note": "Sem caminho local; análise de código aguarda checkout autorizado."}
            return analyze_project_path(root)

        if task.kind == "diagnose":
            # complete/incomplete_reasons também no topo, espelhando
            # analysis (como audit/security-audit): consumidor que olha
            # só o topo/findings via diagnóstico incompleto (ignorado,
            # truncado, sem checkout) como concluído sem achados.
            analysis = analyze_project_path(root) if root else {
                "exists": False, "complete": False,
                "incomplete_reasons": ["not-analyzed"]}
            return {"complete": analysis["complete"],
                    "incomplete_reasons": list(
                        analysis["incomplete_reasons"]),
                    "analysis": analysis,
                    "findings": [] if analysis.get("exists") else ["Checkout local não disponível para diagnóstico."]}

        if task.kind == "plan":
            return {"steps": [title for _, _, title in CYCLE],
                    "implementation_branch": f"lume-fabrica/{project.id}",
                    "protected_branches": ["main", "PLAY"]}

        if task.kind == "security-audit":
            # Sem checkout (ou caminho inexistente/arquivo) NÃO é "0
            # achados": nada foi varrido. scanned=False deixa a evidência
            # honesta em vez de parecer auditoria limpa.
            if root is None or not root.is_dir():
                return {"scanned": False, "complete": False,
                        "incomplete_reasons": ["not-scanned"],
                        "secret_findings": [], "finding_count": 0,
                        "note": "Checkout local não disponível; varredura de segredos não executada."}
            findings = [{**f, "path": redact_text(str(f.get("path", "")))}
                        for f in scan_path_for_secrets(root)]
            analysis = analyze_project_path(root)
            return {"scanned": True,
                    **audit_completeness(analysis, findings,
                                         scanned=True),
                    "analysis": analysis,
                    "secret_findings": findings,
                    "finding_count": len(findings)}

        if task.kind == "test-plan":
            return {"unit": "JUnit", "instrumented": "Espresso", "lint": "Android Lint",
                    "static_analysis": "Detekt",
                    "command": redact_text(project.test_command) or "(configurar por projeto)"}

        if task.kind == "build-plan":
            # Planning only in Phase 1: no APK is built or published automatically.
            assert_branch_writable(f"lume-fabrica/{project.id}")
            return {"command": redact_text(project.build_command) or "./gradlew assembleDebug",
                    "artifact": "APK Debug", "integrity": "SHA-256",
                    "publish_automatically": False}

        if task.kind == "report":
            status = self._store_call(self.store.status)
            # Relatório é artefato compartilhável: status traz texto livre
            # (eventos, repositório) que pode conter segredo colado.
            body = redact_text(
                "# Relatório do ciclo\n\n```json\n"
                + json.dumps(status, ensure_ascii=False, indent=2)
                + "\n```\n")
            # Título também aparece no status/painel: redigir como o corpo.
            # Chave por tarefa: crash/recover entre gravar o relatorio e
            # concluir a tarefa reexecuta o efeito; sem chave gravava um
            # 2o relatorio (sonda run_until_idle E). Primeira gravacao
            # vence; corpo e snapshot do 1o efeito.
            report_id = self._store_call(lambda: self.store.add_report(
                project.id, redact_text(f"Ciclo {project.name}"), body,
                idempotency_key=f"task:{task.id}:report"))
            return {"report_id": report_id}

        raise ValueError(f"Tipo de tarefa desconhecido: {task.kind}")
