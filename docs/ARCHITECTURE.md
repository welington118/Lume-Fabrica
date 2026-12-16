# Arquitetura inicial

## Princípios
- Núcleo independente de provedor de IA.
- Agentes futuros serão adaptadores isolados; nenhum agente recebe acesso irrestrito ao sistema.
- Operações de escrita passam por política explícita.
- Branches protegidas (main/master/production e PLAY) são bloqueadas.
- Tentativas são limitadas para evitar loops infinitos.
- Falhas devem ser registradas e nunca apresentadas como sucesso.

## Módulos atuais
- `models.py`: modelo de tarefa e estados.
- `policy.py`: decisões de segurança para branches e ações destrutivas.
- `orchestrator.py`: execução limitada de uma tarefa por vez.
- `cli.py`: verificação básica da instalação.

## Próximas etapas
1. Persistência SQLite e recuperação após reinício.
2. Registro estruturado de eventos e auditoria.
3. Adaptadores GitHub somente leitura.
4. Executor isolado com permissões mínimas.
5. Agentes especializados com contratos de entrada/saída.
6. Integração CI, testes Android e armazenamento de artefatos.
7. Painel de monitoramento.

Nenhum agente de IA externo é conectado ou executado automaticamente nesta versão.
