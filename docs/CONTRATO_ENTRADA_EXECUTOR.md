# Contrato de entrada do executor (especificação local, 2026-12-22)

Pedido do ChatGPT (revisor) após a auditoria de chamadores das 15:30:
fechar por escrito **por onde** se entra no executor, para que ligar
CLI/orquestrador no futuro não pule o gate. Local, custo 0, nada
publicado; autonomia real segue não provada.

## Regra única de entrada

**Toda execução de adapter passa por `run_gated(store, adapter, request)`.**
É o único ponto de entrada de produção. Ele impõe, nesta ordem:

1. `request.validate()` (instrução, workdir, branches, timeout, custo).
2. `requires_approval=False` só vale para adapter que declara
   `requires_human_approval = False` (mock). Adapter real ou
   desconhecido sem aprovação ⇒ `blocked_policy`, sem tocar o store.
3. Gate de custo, `available()` e `preflight()` (isolamento etc.)
   **antes** de pedir/consumir aprovação — decisão humana não é
   queimada nem fura critério. Adapter explosivo/malformado aqui ⇒
   `blocked_policy` fail-closed, sem spawn.
4. Aprovação humana vinculada a action + payload exatos (inclui
   executor e `cost_mode`): sem aprovação consumível ⇒
   `waiting_approval` e nada executa; com aprovação, ela é
   **consumida antes** de executar (uso único, crash não reusa).
5. Só então `adapter.execute(request)`, uma vez. Exceção ⇒ `failed`
   com evidência (aprovação continua consumida). Resultado
   malformado ou evidência de outro executor ⇒ recusado.

## O que é interno (não é entrada)

- `ExecutorAdapter.execute()` é **interno**: existe para o `run_gated`
  chamar e para subclasses chamarem `super().execute()`. Chamá-lo de
  fora de `executors.py` pula aprovação, custo e preflight — proibido.
- `make_executor(name, ...)` só **constrói** o adapter; construir não
  autoriza nada. Quem constrói continua obrigado a entrar por
  `run_gated`.
- Acesso dinâmico equivalente (`getattr(adapter, "execute")(...)`)
  conta como chamada direta e também é proibido fora do gate.

## Chamadores permitidos hoje (lista fechada)

| Ponto | Quem pode chamar |
|---|---|
| `run_gated` | `simulated_operation.py`, `android_mock_pipeline.py` (ambos mock/simulado) |
| `adapter.execute` | só `run_gated`, dentro de `executors.py` |
| `super().execute` | subclasses em `executors.py` (pós-checagem de escopo) |
| `make_executor` | ninguém em produção ainda |
| importar `executors` | os dois acima + `isolation_probe.py` (`IsolationProof`, `redact`) + `workspace_evidence.py` (`ExecutionEvidence`) |

CLI, orquestrador, agents, dashboard e `__main__` têm **zero**
referência a executor — hoje não existe caminho de produção até
executor real, coerente com "autonomia real não provada".

## Guardião automático

`tests/test_contrato_entrada_executor.py` varre `src/` por AST e
falha se: surgir `.execute(` fora dos pontos permitidos (exceto
`self.db.execute` do SQLite em `store.py`), novo chamador de
`run_gated`/`make_executor`, import de `executors` fora da lista, ou
`getattr(..., "execute")` dinâmico. Adicionar chamador novo exige
atualizar este contrato e a lista do teste **na mesma mudança** —
revisão consciente, não acidente.

## Limite honesto

Python não tem fronteira de segurança dentro do mesmo processo: quem
já executa código arbitrário na Fábrica pode ignorar o contrato. O
guardião protege contra ligação acidental/desatenta futura, não
contra código malicioso com acesso ao repositório. A barreira real
continua sendo: aprovação humana de uso único, custo zero,
`preflight` de isolamento (probe ainda não executado) e autorização
separada de Welington para executor real. Publicar esta especificação
e o teste é item de permissão (pacote pós-PR #2).
