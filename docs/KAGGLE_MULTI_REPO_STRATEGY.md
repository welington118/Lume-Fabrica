# Estratégia Kaggle para o ecossistema GitHub

## Objetivo

Usar Kaggle como ambiente complementar de pesquisa, análise de dados, avaliação de modelos e benchmarks. GitHub continua sendo a fonte oficial do código, histórico, revisão e CI. Kaggle não deve fazer merge, publicar releases ou escrever diretamente em branches protegidas.

## Repositórios confirmados na conexão atual

### Lume Fábrica
- Branch de integração existente: `integration/kaggle-api`.
- Workflow existente: `.github/workflows/kaggle-api-check.yml`.
- Secret esperado pelo workflow atual: `KAGGLE_API_TOKEN`.
- O workflow apenas valida autenticação da API; não envia código-fonte nem executa alterações no repositório. A execução mais recente falhou na etapa de presença do secret, indicando que `KAGGLE_API_TOKEN` não está disponível para esse repositório/branch.

### Lume 2 Launcher
- Branch de trabalho autorizada: `recovery/lume2-0.9.697-source-import`.
- Integração preparada em `.github/workflows/lume2-kaggle-audit.yml`.
- Notebook: `research/kaggle/Lume2_Structural_Audit.ipynb`.
- Exportador: `scripts/export_kaggle_inventory.py`.
- A análise usa apenas metadados estruturais; não exporta conteúdo do código-fonte.
- O workflow do Lume 2 exige `KAGGLE_USERNAME` e `KAGGLE_API_TOKEN` como GitHub Actions secrets.

## Política para novos repositórios

Antes de habilitar Kaggle em outro repositório:

1. Confirmar nome, acesso e branch de desenvolvimento autorizada.
2. Ler as regras locais (por exemplo, `AGENTS.md`) e workflows existentes.
3. Escolher um caso de uso real: datasets, classificação, benchmark de modelos, análise estatística ou experimento reproduzível.
4. Exportar somente os dados necessários, com minimização e revisão de privacidade.
5. Armazenar credenciais em GitHub Actions Secrets/Kaggle Secrets, nunca no código ou nos artefatos.
6. Usar workflow manual inicialmente; habilitar agendamento somente depois de validar custo, duração e estabilidade.
7. Guardar logs e resultados como artefatos com retenção definida.
8. Manter Kaggle sem permissão de escrita no GitHub. Resultados de IA são recomendações e devem passar por testes e revisão.
9. Nunca escrever em `main`, branches PLAY, produção ou branches protegidas sem autorização explícita.
10. Não enviar código privado, arquivos de configuração, tokens, APKs assinados ou dados pessoais para datasets/notebooks públicos.

## Limitações conhecidas

- A conexão GitHub disponível nesta sessão identificou dois repositórios do proprietário: Lume 2 Launcher e Lume Fábrica.
- Outros projetos precisam ser compartilhados com a integração GitHub ou identificados por URL antes de qualquer alteração.
- A autenticação Kaggle não foi testada nesta execução; a existência dos workflows não prova que os secrets estejam configurados nem que os notebooks tenham executado.
- Kaggle não substitui testes locais, Gradle, pytest, Android Lint, builds ou revisão de código.

## Ordem recomendada

1. Validar o workflow Kaggle já existente no Lume Fábrica.
2. Configurar e executar a auditoria estrutural privada do Lume 2.
3. Auditar cada novo repositório e habilitar somente experimentos que tenham benefício técnico demonstrável.
