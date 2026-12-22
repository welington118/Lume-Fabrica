# Cliente Kaggle Lume-Fabrica — diff local (preparação, sem publicar)

Data: 2026-12-21 ~02:47 America/Sao_Paulo. Indicação do ChatGPT na fila
noturna (opção a). Nada publicado, nenhum workflow executado, nenhum secret
acessado, custo zero.

- `kaggle_client.py` (sha256 b39c1e87…): stdlib apenas, base
  `https://www.kaggle.com/api/v1`, Bearer via env `KAGGLE_API_TOKEN`
  (token nunca em repr/erro/log), transporte injetável, retry limitado só
  em GET idempotente (5xx/offline), 401/403 → auth, 429 → parar.
  Só leitura: `list_kernels` (`kernels/list`, group=profile) e
  `list_datasets` (`datasets/list`). Push/execução de kernel fora do escopo.
- `test_kaggle_client.py` (a0cae3a9…): **7/7 testes mock OK** executados,
  zero rede, token falso de teste.
- Limites: contrato conferido em docs públicas, **não provado contra a API
  real** — prova exige secret `KAGGLE_API_TOKEN` registrado por Welington
  no GitHub + autorização dele p/ executar workflow na branch
  `integration/kaggle-api`. Publicar este diff (branch/PR) também exige
  autorização separada. Resultado do notebook MultiIA segue desconhecido.

## Auditoria/endurecimento 2026-12-21 (fila sem permissão/custo)

Ver `AUDITORIA-2026-12-21.md` e `melhorias-2026-12-21.diff` (aplicado só
localmente, não publicado). Correções: redirect só p/ mesma origem
https (urllib vazava Authorization cross-host), 429 hard stop mesmo via
HTTPError + Retry-After exposto, teto de corpo 10 MiB, validação de
token/timeout/retry/page_size, TLS sem retry em erro de certificado.
Testes: **18/18 mock OK**, zero rede/secret/custo. Publicar e provar
contra a API real seguem exigindo autorização + secret de Welington.
