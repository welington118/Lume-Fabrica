# Fila de tarefas da Fábrica Lume

## Estado
Fila local para agendamento e reserva de tarefas tipadas. É um componente de coordenação, não um executor: não inicia shell, Python externo, Gradle, agentes, Docker, AVD ou workflows.

## Operação

```bash
python3 factory/scripts/factory_task_queue.py --root /tmp/lume-queue enqueue STATIC_CHECKS --project-id lume2-launcher --description "Verificações estáticas"
python3 factory/scripts/factory_task_queue.py --root /tmp/lume-queue list
python3 factory/scripts/factory_task_queue.py --root /tmp/lume-queue claim --worker-id worker-01 --lease-seconds 900
```

A API Python `TaskQueue.finish()` exige o mesmo worker e claim que reservou a tarefa. Uma conclusão `SUCCEEDED` exige SHA-256 de relatório. A expiração da lease devolve uma tarefa RUNNING à fila na próxima reserva.

## Controles
- Tipos de tarefa são allowlist fixa; payload só aceita campos textuais conhecidos.
- Não existe campo `command`, caminho executável, prompt de agente ou script no payload.
- ID de tarefa é UUID gerado pelo módulo.
- Lock entre processos usa criação atômica de diretório. Se o processo morrer e deixar lock abandonado, a fila falha fechada; um operador deve inspecionar antes de remover o lock.
- Lease limita reserva concorrente e permite recuperação de worker interrompido.
- Arquivos JSON são gravados por substituição atômica e flush/fsync.
- Armazenamento é local e single-host; não é fila distribuída, não tem backup remoto nem autenticação entre usuários do mesmo host.
- O worker ainda precisa ser implementado em sandbox isolado, com política de rede e filesystem independente, validação de diff e aprovação separada.

## Testes
`python3 -m unittest discover -s factory/tests -p "test_*.py" -v`
