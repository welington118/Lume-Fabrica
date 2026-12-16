# Arquitetura da Lume Fábrica

## Princípios
- Núcleo independente de provedor de IA.
- Agentes futuros serão adaptadores isolados; nenhum agente recebe acesso irrestrito ao sistema.
- Operações de escrita passam por política explícita.
- Branches protegidas (main/master/production e PLAY) são bloqueadas.
- Tentativas são limitadas para evitar loops infinitos.
- Falhas são registradas e nunca apresentadas como sucesso.

## Módulos
- `models.py`: modelo de tarefa e estados.
- `policy.py`: decisões de segurança para branches e ações destrutivas.
- `orchestrator.py`: execução limitada de uma tarefa por vez e recuperação no reinício.
- `persistence.py`: armazenamento SQLite de tarefas e eventos de auditoria.
- `cli.py`: verificação básica da instalação.

## Persistência e auditoria
O `SQLiteTaskStore` cria as tabelas `tasks` e `events`. O orquestrador pode ser iniciado com um store para carregar tarefas já existentes. Cada inclusão, início, bloqueio e conclusão gera evento. O conteúdo dos eventos é JSON; erros de worker registram o tipo da exceção, sem armazenar mensagens potencialmente sensíveis.

O SQLite é local e não substitui backup. Tokens, senhas e chaves nunca devem ser gravados no banco.

## Próximas etapas
1. Integração GitHub somente leitura, com escopo mínimo.
2. Executor isolado (sandbox) com limites de CPU, memória, tempo e rede.
3. Agentes especializados com contratos de entrada/saída e aprovação humana para ações de escrita.
4. Integração CI, testes Android e armazenamento verificável de artefatos.
5. Painel de monitoramento e exportação de relatórios.

Nenhum agente de IA externo é conectado ou executado automaticamente nesta versão.
