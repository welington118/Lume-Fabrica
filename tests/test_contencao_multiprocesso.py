"""Contencao REAL multi-processo (sonda contencao-multiprocesso
2026-12-31): processos reais + SQLite real, sem mock de busy.

Achados na base: (1) release_claim decrementava attempts e o proximo
claim reutilizava o mesmo token de fencing -- worker antigo concluía
o claim novo entre processos; (2) complete/fail/release repetidos
apos commit sem ack levantavam TaskOwnershipLostError, indistinguivel
de perda real de posse. Correcao: claim_generation monotona por claim
(token completo attempts+generation) + repeticao idempotente com o
mesmo token e mesmo conteudo; divergente recusado sem sobrescrever.
"""
import json
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))
from lume_fabrica.models import Project  # noqa: E402
from lume_fabrica.store import Store, TaskOwnershipLostError  # noqa: E402

PROJ = Project(id="proj", name="Proj",
               repository="welington118/Lume-Fabrica",
               authorized_branch="dev/isolada", local_path="")

CHILD = r"""
import json, sqlite3, sys, time
from pathlib import Path
root, db, mode, args = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
sys.path.insert(0, str(Path(root) / "src"))
out = {"mode": mode}
try:
    if mode == "hold-lock":
        conn = sqlite3.connect(db, timeout=5)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("UPDATE tasks SET updated_at=updated_at")
        Path(args[0]).write_text("locked")
        time.sleep(float(args[1]))
        conn.execute("COMMIT"); conn.close()
    elif mode == "kill-writer":
        conn = sqlite3.connect(db, timeout=5)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("UPDATE tasks SET status='done',"
                     " result='{\"fantasma\":1}'")
        Path(args[0]).write_text("writing")
        time.sleep(60)
    else:
        from lume_fabrica.orchestrator import Orchestrator
        from lume_fabrica.retrying import RetryPolicy
        from lume_fabrica.store import Store
        if mode == "run-once":
            store = Store(db, busy_timeout_ms=int(args[0]))
            orch = Orchestrator(store, retry_policy=RetryPolicy(
                max_attempts=int(args[1]), base_delay_seconds=float(args[2]),
                max_delay_seconds=float(args[3]),
                max_total_seconds=float(args[4])),
                transient_delay_seconds=0)
            out["result"] = orch.run_once(); store.close()
        elif mode == "claim":
            if args:
                deadline = time.monotonic() + 10
                while not Path(args[0]).exists():
                    if time.monotonic() > deadline:
                        raise TimeoutError("barreira")
                    time.sleep(0.005)
            store = Store(db, busy_timeout_ms=5000)
            task = store.claim_next_task()
            out["task"] = None if task is None else {
                "id": task.id, "attempts": task.attempts,
                "generation": task.claim_generation}
            store.close()
        elif mode in ("complete", "fail", "release"):
            store = Store(db, busy_timeout_ms=5000)
            kw = {"expected_attempts": int(args[1]),
                  "expected_generation": int(args[2])}
            if mode == "complete":
                store.complete_task(int(args[0]), json.loads(args[3]), **kw)
            elif mode == "fail":
                out["status"] = store.fail_task(
                    int(args[0]), args[3], backoff_seconds=0, **kw).value
            else:
                out["status"] = store.release_claim(
                    int(args[0]), args[3], delay_seconds=0, **kw).value
            store.close()
        elif mode == "add-report":
            deadline = time.monotonic() + 10
            while not Path(args[0]).exists():
                if time.monotonic() > deadline:
                    raise TimeoutError("barreira")
                time.sleep(0.005)
            store = Store(db, busy_timeout_ms=5000)
            out["report_id"] = store.add_report(
                "proj", "Relatorio", "corpo", idempotency_key=args[1])
            store.close()
        else:
            raise ValueError(mode)
    out["ok"] = True
except BaseException as exc:
    out["ok"] = False
    out["error_type"] = type(exc).__name__
print(json.dumps(out))
"""


def spawn(db, mode, *args):
    return subprocess.Popen(
        [sys.executable, "-c", CHILD, str(ROOT), str(db), mode,
         *[str(a) for a in args]],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish(proc, timeout=30):
    stdout, stderr = proc.communicate(timeout=timeout)
    lines = [ln for ln in stdout.strip().splitlines() if ln.strip()]
    if not lines:
        raise AssertionError(f"filho sem saida: {stderr[-500:]}")
    return json.loads(lines[-1])


def wait_file(path, timeout=15):
    deadline = time.monotonic() + timeout
    while not Path(path).exists():
        if time.monotonic() > deadline:
            raise TimeoutError(path)
        time.sleep(0.01)


class ContencaoMultiprocessoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.counter = 0

    def tearDown(self):
        self.tmp.cleanup()

    def fresh(self, max_attempts=3):
        self.counter += 1
        db = self.dir / f"f{self.counter}.db"
        store = Store(db)
        store.add_project(PROJ)
        tid = store.create_task(
            project_id="proj", agent_id="architecture", title="Analisar",
            kind="analyze", max_attempts=max_attempts,
            idempotency_key=f"t{self.counter}")
        store.close()
        return db, tid

    def raw(self, db, sql, params=()):
        conn = sqlite3.connect(db, timeout=5)
        try:
            rows = conn.execute(sql, params).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def test_transitoria_retry_conclui_uma_vez(self):
        db, tid = self.fresh()
        ready = self.dir / "a.ready"
        holder = spawn(db, "hold-lock", ready, 0.7)
        wait_file(ready)
        out = finish(spawn(db, "run-once", 100, 10, 0.05, 0.2, 5))
        finish(holder)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["result"]["status"], "done")
        row = self.raw(db, "SELECT status,attempts FROM tasks WHERE id=?",
                       (tid,))[0]
        self.assertEqual(row, ("done", 1))
        eventos = self.raw(
            db, "SELECT COUNT(*) FROM events WHERE message LIKE '%conclu%'"
        )[0][0]
        self.assertEqual(eventos, 1)

    def test_esgotamento_store_busy_limitado_sem_falhar(self):
        db, tid = self.fresh(max_attempts=1)
        ready = self.dir / "b.ready"
        holder = spawn(db, "hold-lock", ready, 3.0)
        wait_file(ready)
        started = time.monotonic()
        out = finish(spawn(db, "run-once", 100, 3, 0.05, 0.1, 1.0))
        elapsed = time.monotonic() - started
        self.assertEqual(out["result"]["status"], "store_busy")
        self.assertLess(elapsed, 2.5)  # sem retry infinito/quente
        row = self.raw(db, "SELECT status,attempts FROM tasks WHERE id=?",
                       (tid,))[0]
        self.assertEqual(row, ("pending", 0))  # nao consumiu nem falhou
        finish(holder)
        out = finish(spawn(db, "run-once", 100, 4, 0.05, 0.2, 5))
        self.assertEqual(out["result"]["status"], "done")

    def test_fencing_pos_release_token_antigo_recusado(self):
        db, tid = self.fresh()
        claim_a = finish(spawn(db, "claim"))["task"]
        rel = finish(spawn(db, "release", tid, claim_a["attempts"],
                           claim_a["generation"], "transitorio"))
        self.assertTrue(rel["ok"], rel)
        claim_b = finish(spawn(db, "claim"))["task"]
        # attempts reutilizado (1==1); generation distingue os claims.
        self.assertEqual(claim_b["attempts"], claim_a["attempts"])
        self.assertGreater(claim_b["generation"], claim_a["generation"])
        old = finish(spawn(db, "complete", tid, claim_a["attempts"],
                           claim_a["generation"], json.dumps({"velho": 1})))
        self.assertFalse(old["ok"])
        self.assertEqual(old["error_type"], "TaskOwnershipLostError")
        row = self.raw(db, "SELECT status,result FROM tasks WHERE id=?",
                       (tid,))[0]
        self.assertEqual(row[0], "running")
        self.assertNotIn("velho", row[1])
        new = finish(spawn(db, "complete", tid, claim_b["attempts"],
                           claim_b["generation"], json.dumps({"novo": 1})))
        self.assertTrue(new["ok"], new)

    def test_fencing_pos_recover_token_antigo_recusado(self):
        db, tid = self.fresh()
        claim_a = finish(spawn(db, "claim"))["task"]
        self.raw(db, "UPDATE tasks SET "
                     "started_at='2020-01-01T00:00:00+00:00' WHERE id=?",
                 (tid,))
        store = Store(db)
        self.assertEqual(store.recover_interrupted(stale_after_minutes=60), 1)
        store.close()
        claim_b = finish(spawn(db, "claim"))["task"]
        self.assertGreater(claim_b["generation"], claim_a["generation"])
        old = finish(spawn(db, "fail", tid, claim_a["attempts"],
                           claim_a["generation"], "falha velha"))
        self.assertFalse(old["ok"])
        self.assertEqual(old["error_type"], "TaskOwnershipLostError")
        row = self.raw(db, "SELECT status FROM tasks WHERE id=?", (tid,))[0]
        self.assertEqual(row, ("running",))

    def test_kill_escritor_meio_transacao_integro(self):
        db, tid = self.fresh()
        store = Store(db)
        task = store.claim_next_task()
        store.complete_task(task.id, {"ok": 1},
                            expected_attempts=task.attempts,
                            expected_generation=task.claim_generation)
        store.close()
        ready = self.dir / "e.ready"
        writer = spawn(db, "kill-writer", ready)
        wait_file(ready)
        writer.send_signal(signal.SIGKILL)
        writer.wait(timeout=10)
        self.assertEqual(self.raw(db, "PRAGMA integrity_check"), [("ok",)])
        self.assertEqual(self.raw(db, "PRAGMA foreign_key_check"), [])
        row = self.raw(db, "SELECT status,result FROM tasks WHERE id=?",
                       (tid,))[0]
        self.assertEqual(row[0], "done")  # commit anterior intacto
        self.assertEqual(json.loads(row[1]), {"ok": 1})  # sem fantasma

    def test_claim_unico_entre_processos(self):
        db, tid = self.fresh()
        barrier = self.dir / "f.go"
        procs = [spawn(db, "claim", barrier) for _ in range(8)]
        barrier.write_text("go")
        outs = [finish(p) for p in procs]
        winners = [o for o in outs if o.get("task")]
        self.assertTrue(all(o["ok"] for o in outs), outs)
        self.assertEqual(len(winners), 1)
        self.assertEqual(winners[0]["task"]["id"], tid)
        row = self.raw(db, "SELECT status,attempts FROM tasks WHERE id=?",
                       (tid,))[0]
        self.assertEqual(row, ("running", 1))

    def test_complete_repetido_idempotente_divergente_recusado(self):
        db, tid = self.fresh()
        claim = finish(spawn(db, "claim"))["task"]
        args = (tid, claim["attempts"], claim["generation"])
        self.assertTrue(finish(spawn(
            db, "complete", *args, json.dumps({"v": 1})))["ok"])
        again = finish(spawn(db, "complete", *args, json.dumps({"v": 1})))
        self.assertTrue(again["ok"], again)  # commit sem ack: sucesso
        divergent = finish(spawn(
            db, "complete", *args, json.dumps({"v": 2})))
        self.assertFalse(divergent["ok"])
        row = self.raw(db, "SELECT status,result FROM tasks WHERE id=?",
                       (tid,))[0]
        self.assertEqual((row[0], json.loads(row[1])), ("done", {"v": 1}))
        eventos = self.raw(
            db, "SELECT COUNT(*) FROM events WHERE message LIKE '%conclu%'"
        )[0][0]
        self.assertEqual(eventos, 1)  # sem evento duplicado

    def test_fail_e_release_repetidos_idempotentes(self):
        db, tid = self.fresh()
        claim = finish(spawn(db, "claim"))["task"]
        args = (tid, claim["attempts"], claim["generation"])
        first = finish(spawn(db, "fail", *args, "erro real"))
        again = finish(spawn(db, "fail", *args, "erro real"))
        self.assertTrue(first["ok"] and again["ok"], (first, again))
        self.assertEqual(again["status"], first["status"])
        divergent = finish(spawn(db, "fail", *args, "outro erro"))
        self.assertFalse(divergent["ok"])
        row = self.raw(db, "SELECT status,attempts,error FROM tasks "
                           "WHERE id=?", (tid,))[0]
        self.assertEqual(row, ("pending", 1, "erro real"))

        db, tid = self.fresh()
        claim = finish(spawn(db, "claim"))["task"]
        args = (tid, claim["attempts"], claim["generation"])
        first = finish(spawn(db, "release", *args, "transitorio"))
        again = finish(spawn(db, "release", *args, "transitorio"))
        self.assertTrue(first["ok"] and again["ok"], (first, again))
        row = self.raw(db, "SELECT status,attempts FROM tasks WHERE id=?",
                       (tid,))[0]
        self.assertEqual(row, ("pending", 0))  # decrementou uma vez so

    def test_add_report_mesma_chave_entre_processos(self):
        db, _ = self.fresh()
        barrier = self.dir / "i.go"
        procs = [spawn(db, "add-report", barrier, "chave-unica")
                 for _ in range(8)]
        barrier.write_text("go")
        outs = [finish(p) for p in procs]
        self.assertTrue(all(o["ok"] for o in outs), outs)
        self.assertEqual(len({o["report_id"] for o in outs}), 1)
        total = self.raw(db, "SELECT COUNT(*) FROM reports")[0][0]
        self.assertEqual(total, 1)

    def test_migracao_banco_sem_claim_generation(self):
        db, tid = self.fresh()
        self.raw(db, "ALTER TABLE tasks DROP COLUMN claim_generation")
        store = Store(db)  # migra sob trava, geracao volta como 0
        task = store.get_task(tid)
        self.assertEqual(task.claim_generation, 0)
        claimed = store.claim_next_task()
        self.assertEqual((claimed.attempts, claimed.claim_generation),
                         (1, 1))
        store.close()

    def test_generation_adulterada_ilegivel_e_token_invalido(self):
        db, tid = self.fresh()
        store = Store(db)
        task = store.claim_next_task()
        for bad in (0, -1, True, "1", 1.5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                store.complete_task(tid, {}, expected_attempts=1,
                                    expected_generation=bad)
        with self.assertRaises(TaskOwnershipLostError):
            store.complete_task(tid, {}, expected_attempts=task.attempts,
                                expected_generation=task.claim_generation + 9)
        store.db.execute(
            "UPDATE tasks SET claim_generation='lixo' WHERE id=?", (tid,))
        store.db.commit()
        with self.assertRaises(ValueError):
            store.get_task(tid)  # linha ilegivel nao circula como valida
        store.close()


if __name__ == "__main__":
    unittest.main()
