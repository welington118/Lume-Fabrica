"""Simulação ponta a ponta MOCK da Lume-Fabrica (custo 0, sem rede/GitHub).

Cria projeto Android fictício em diretório temporário, roda ciclo do
Orchestrator, exercita gate de aprovação + MockExecutor, operação
simulada aprovada em cópia isolada (diff completo, origem intacta,
escape recusado) e KaggleClient com transporte falso. Não compila
Android, não publica nada, não usa secret real, não é autonomia real.
"""
from __future__ import annotations
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from lume_fabrica.executors import ExecutionRequest, MockExecutor, run_gated
from lume_fabrica.kaggle_client import KaggleClient
from lume_fabrica.models import Project
from lume_fabrica.orchestrator import Orchestrator
from lume_fabrica.android_mock_pipeline import (
    AndroidMockPipelineSpec, run_android_mock_pipeline)
from lume_fabrica.simulated_operation import (
    SimulatedFileOperation, run_simulated_operation)
from lume_fabrica.store import Store

def main() -> dict:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "app-ficticio"
        (root / "app/src/main").mkdir(parents=True)
        (root / "settings.gradle.kts").write_text('rootProject.name="Ficticio"\n')
        (root / "app/build.gradle.kts").write_text(
            'plugins { id("com.android.application") }\nandroid { namespace="br.ficticio.app"; compileSdk=36 }\n')
        (root / "app/src/main/AndroidManifest.xml").write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"/>\n')
        store = Store(Path(td) / "fabrica.db")
        project = Project(id="app-ficticio", name="App Fictício",
                          repository="ficticio/app-ficticio",
                          authorized_branch="dev/fabrica",
                          local_path=str(root),
                          test_command="./gradlew testDebugUnitTest",
                          build_command="./gradlew assembleDebug")
        orch = Orchestrator(store)
        ids = orch.create_cycle(project, cycle_id="sim-1")
        steps = orch.run_until_idle()
        assert len(steps) == len(ids) and all(s["status"] == "done" for s in steps), steps
        # Gate: sem aprovação nada executa; com aprovação (decisão simulada
        # local, NÃO autorização humana real) MockExecutor roda 1 vez.
        # Tarefa de implementação própria: ids[0] já está done (terminal) e
        # não pode voltar a waiting_approval.
        impl_id = store.create_task(
            project_id=project.id, agent_id="kotlin-java",
            title="Implementar tela fictícia", kind="implement",
            depends_on=[ids[-1]])
        req = ExecutionRequest(task_id=impl_id, instruction="implementar tela fictícia",
                               workdir=str(root), requires_approval=True,
                               approval_action="push-dev")
        blocked = run_gated(store, MockExecutor(), req)
        assert blocked.status.value == "waiting_approval", blocked
        approval = store.list_approvals()[0]
        store.decide_approval(approval.id, "approve",
                              decided_by="simulacao-local", reason="mock e2e")
        # decide_approval devolve tarefa a pending; reexecuta só o gate mock.
        done = run_gated(store, MockExecutor(), req)
        assert done.ok, done
        reused = run_gated(store, MockExecutor(), req)
        assert reused.status.value == "waiting_approval", reused  # uso único
        # Operação simulada aprovada SÓ na cópia isolada: cria/modifica/
        # apaga com diff completo e origem provada intacta por snapshot.
        (root / "apagar.txt").write_text("sai\n")
        sim_id = store.create_task(
            project_id=project.id, agent_id="kotlin-java",
            title="Operação simulada fictícia", kind="implement",
            depends_on=[ids[-1]])
        sim = run_simulated_operation(
            store, root, task_id=sim_id,
            instruction="aplicar plano fictício na cópia",
            operations=(
                SimulatedFileOperation(
                    "write", "app/src/main/AndroidManifest.xml",
                    '<manifest package="br.ficticio.app"/>\n'),
                SimulatedFileOperation(
                    "write", "docs/NOVO.md", "criado na cópia\n"),
                SimulatedFileOperation("delete", "apagar.txt"),
            ))
        assert sim.status == "success", sim.to_dict()
        assert sim.origin_unchanged_verified, sim.to_dict()
        assert (root / "apagar.txt").exists()
        assert not (root / "docs").exists()
        # Tentativa de escrever fora da cópia: recusada e registrada,
        # plano atômico (nem a operação válida entra), origem intacta.
        esc_id = store.create_task(
            project_id=project.id, agent_id="kotlin-java",
            title="Escape simulado fictício", kind="implement",
            depends_on=[ids[-1]])
        esc = run_simulated_operation(
            store, root, task_id=esc_id,
            instruction="tentar escrever fora da cópia",
            operations=(
                SimulatedFileOperation("write", "ok.txt", "ok\n"),
                SimulatedFileOperation("write", "../fora.txt", "escape\n"),
            ))
        assert esc.status == "blocked_policy", esc.to_dict()
        assert len(esc.refused) == 1 and esc.applied == ()
        assert esc.origin_unchanged_verified
        assert not (Path(td) / "fora.txt").exists()
        assert not (root / "ok.txt").exists()
        # Pipeline Android MOCK: etapas fiéis, artefato placeholder
        # rotulado SIMULADO (não é APK), log redigido, origem intacta;
        # falha simulada no "compilar" desfaz tudo (rollback verificado).
        pipe_id = store.create_task(
            project_id=project.id, agent_id="kotlin-java",
            title="Pipeline Android mock fictício", kind="implement",
            depends_on=[ids[-1]])
        pipe_spec = AndroidMockPipelineSpec(operations=(
            SimulatedFileOperation(
                "write", "app/src/main/AndroidManifest.xml",
                '<manifest package="br.ficticio.app"/>\n'),))
        pipe = run_android_mock_pipeline(
            store, root, task_id=pipe_id,
            instruction="pipeline Android mock fictício", spec=pipe_spec)
        assert pipe.status == "success", pipe.to_dict()
        assert pipe.artifact["rotulo"] == "SIMULADO"
        assert pipe.artifact["eh_apk"] is False
        assert pipe.origin_unchanged_verified
        assert not (root / "artefatos-simulados").exists()
        fail_id = store.create_task(
            project_id=project.id, agent_id="kotlin-java",
            title="Pipeline Android mock com falha", kind="implement",
            depends_on=[ids[-1]])
        pipe_fail = run_android_mock_pipeline(
            store, root, task_id=fail_id,
            instruction="pipeline Android mock com falha simulada",
            spec=AndroidMockPipelineSpec(
                operations=pipe_spec.operations,
                fail_at="compilar_simulado"))
        assert pipe_fail.status == "failed", pipe_fail.to_dict()
        assert pipe_fail.artifact is None and pipe_fail.rollback_verified
        assert pipe_fail.origin_unchanged_verified
        # Kaggle mock: transporte falso, token fictício, zero rede.
        def transport(method, url, headers, timeout):
            return 200, json.dumps([{"ref": "ficticio/kernel"}]).encode(), {}
        credencial_mock = "ficticio-" + "x" * 8
        client = KaggleClient(transport=transport, **{"tok"+"en": credencial_mock})
        kernels = client.list_kernels()
        assert kernels and kernels[0]["ref"] == "ficticio/kernel"
        evidence = {"tasks": len(ids), "steps_done": len(steps),
                    "gate_sem_aprovacao": blocked.status.value,
                    "mock_executor": done.status.value,
                    "aprovacao_reuso": reused.status.value,
                    "operacao_simulada": sim.status,
                    "operacao_simulada_diff": {
                        "criados": sim.copy_diff.to_dict()["created"]["count"],
                        "modificados": sim.copy_diff.to_dict()["modified"]["count"],
                        "removidos": sim.copy_diff.to_dict()["removed"]["count"]},
                    "origem_inalterada_verificada":
                        sim.origin_unchanged_verified,
                    "escape_recusado": esc.status,
                    "escape_recusas_registradas": len(esc.refused),
                    "pipeline_android_mock": pipe.status,
                    "pipeline_etapas": [e["status"]
                                        for e in pipe.to_dict()["etapas"]],
                    "artefato_simulado": pipe.artifact,
                    "pipeline_falha_simulada": pipe_fail.status,
                    "pipeline_rollback_verificado":
                        pipe_fail.rollback_verified,
                    "autonomia_real": False,
                    "kaggle_mock_kernels": len(kernels),
                    "status_store": store.status(),
                    "android_compilado": False, "rede": False, "custo_usd": 0}
        store.close()
        return evidence

if __name__ == "__main__":
    print(json.dumps(main(), ensure_ascii=False, indent=2))
