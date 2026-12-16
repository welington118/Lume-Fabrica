# Lume Fábrica

Fábrica autônoma de desenvolvimento para aplicativos Android de código aberto,
com agentes especializados, fila de tarefas, memória técnica, segurança,
rastreabilidade e relatórios com evidências.

> **Estado atual: Fase 1 implementada.** A fábrica já possui orquestrador,
> cadastro de projetos e agentes, fila SQLite com dependências, recuperação de
> tarefas interrompidas, limite de tentativas, auditoria de segredos, painel de
> controle e testes automatizados. Nesta fase ela analisa projetos-alvo somente
> em leitura: não modifica repositórios existentes, não publica APK e não altera
> branches protegidas.

## Missão

Analisar, planejar, programar, corrigir, testar, compilar e evoluir aplicativos
Android com o mínimo possível de intervenção humana, sem perder segurança nem
rastreabilidade. Operações irreversíveis, publicação, credenciais e alterações
em branches protegidas (`main` e `PLAY`) sempre exigem autorização expressa.

## Agentes

Orquestrador central; programador Kotlin/Java; especialista Android; arquitetura;
UI/UX e Design System; tipografia, ícones e widgets; testes; diagnóstico;
segurança e auditoria; compilação e distribuição; documentação e relatórios;
pesquisa de tecnologias open source.

Cada agente tem responsabilidade própria. Tarefas, resultados e histórico são
compartilhados pela memória técnica em SQLite, sem misturar responsabilidades.

## Ciclo autônomo

1. Identificar repositório e branch autorizada.
2. Analisar estrutura e código existente.
3. Identificar erros, avisos e funcionalidades incompletas.
4. Criar plano de desenvolvimento.
5. Distribuir tarefas entre agentes.
6. Implementar correções em branch isolada *(fases seguintes, com aprovação)*.
7. Executar testes unitários e de integração.
8. Compilar APK Debug.
9. Analisar logs e resultados.
10. Corrigir falhas e repetir testes, com limite de tentativas.
11. Criar Pull Request com evidências.
12. Produzir relatório técnico.
13. Aguardar aprovação para alterações protegidas.

Nenhuma tarefa é declarada concluída sem resultado registrado.

## Instalação e execução

Requer Python 3.11 ou superior. Não há dependências externas na Fase 1.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
lume-fabrica init
lume-fabrica agents
```

Sem instalar, usando apenas o código-fonte:

```bash
PYTHONPATH=src python -m lume_fabrica init
PYTHONPATH=src python -m lume_fabrica status
```

## Exemplo de uso

```bash
PYTHONPATH=src python -m lume_fabrica add-project \
  --id lume-launcher \
  --name "Lume Launcher" \
  --repository welington118/Lume2-Launcher \
  --branch main \
  --test-command "./gradlew test" \
  --build-command "./gradlew assembleDebug"

PYTHONPATH=src python -m lume_fabrica create-cycle \
  --project lume-launcher --cycle-id ciclo-001

PYTHONPATH=src python -m lume_fabrica run
PYTHONPATH=src python -m lume_fabrica status
PYTHONPATH=src python -m lume_fabrica dashboard --output dashboard.html
```

Criar o mesmo ciclo novamente com o mesmo `--cycle-id` não duplica tarefas:
cada tarefa possui chave de idempotência. Tarefas interrompidas voltam para a
fila e tarefas concluídas não são repetidas.

## Auditoria e integridade

```bash
PYTHONPATH=src python -m lume_fabrica audit /caminho/do/projeto
PYTHONPATH=src python -m lume_fabrica sha256 app-debug.apk
```

## Testes

```bash
python -m unittest discover -s tests -v
```

## Estrutura

```text
src/lume_fabrica/
  agents.py        agentes especializados
  cli.py           interface de linha de comando
  dashboard.py     painel de controle HTML
  models.py        projetos, agentes e tarefas
  orchestrator.py  ciclo autônomo e execução segura
  security.py      branches protegidas, segredos e SHA-256
  store.py         fila, dependências, memória e relatórios em SQLite
config/            exemplos de integração por projeto
docs/              arquitetura, segurança, tecnologias, fases e relatórios
.github/workflows/ CI da fábrica e modelo Android reutilizável
tests/             testes automatizados
```

## Segurança

- Nunca modificar `main` ou `PLAY` sem autorização expressa.
- Não excluir arquivos ou históricos importantes.
- Não publicar APK automaticamente.
- Não inserir segredos, tokens ou senhas no código.
- Não executar comandos destrutivos sem autorização.
- Usar branches isoladas e Pull Requests para revisão.
- Preservar logs e relatórios mesmo quando os testes falharem.
- Verificar artefatos com SHA-256.
- Limitar tentativas para impedir loops infinitos.
- Não acessar aplicativos bancários nem dados pessoais do usuário.

Veja [docs/SEGURANCA.md](docs/SEGURANCA.md),
[docs/ARQUITETURA.md](docs/ARQUITETURA.md),
[docs/TECNOLOGIAS.md](docs/TECNOLOGIAS.md) e
[docs/FASES.md](docs/FASES.md).
