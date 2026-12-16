# Segurança obrigatória

- Branches `main` e `PLAY` são protegidas: escrita somente com autorização expressa.
- Nenhum arquivo ou histórico importante pode ser excluído pela automação.
- APK nunca é publicado automaticamente; a Fase 1 apenas planeja a compilação.
- Segredos, tokens e senhas nunca entram no código. A auditoria procura padrões
  conhecidos de tokens, chaves privadas e atribuições de segredo.
- Comandos destrutivos conhecidos são bloqueados sem aprovação.
- Correções futuras usam branch isolada e Pull Request para revisão.
- Logs, eventos e relatórios são preservados mesmo em caso de falha.
- Artefatos devem ser verificados com SHA-256.
- Cada tarefa tem limite de tentativas, impedindo loops infinitos.
- A fábrica não acessa aplicativos bancários nem dados pessoais do usuário.
- Projetos-alvo são analisados somente em leitura na Fase 1.
