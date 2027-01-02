#!/usr/bin/env python3
"""Validador mínimo do relatório de evidência (somente biblioteca padrão).

Não é um validador JSON Schema completo: confere campos obrigatórios e
desconhecidos (inclusive aninhados), tipos, enums, formato de
SHA-256/repositório/data-hora, custo finito >= 0, coerência de "provado"
(exemplo fictício nunca é evidência; execução provada exige tentativa) e
padrões óbvios de segredo.
Uso: python3 tools/validar_evidencia.py <relatorio.json> [...]
Saída 0 = válido; 1 = inválido (erros listados); 2 = uso incorreto.
"""
from __future__ import annotations

import json
import math
import re
import sys
from datetime import datetime
from pathlib import Path

STATUS = {"provado", "simulado", "pendente", "bloqueado", "falhou"}
ONDE = {"local", "codespace", "github_actions", "emulador", "fisico", "outro"}
TOPO = {"versao_schema", "exemplo_ficticio", "projeto", "data_hora", "executor",
        "custo_brl", "escopo", "arquivos_alterados", "execucoes", "artefato",
        "falhas_pre_existentes", "limitacoes", "proxima_operacao_autorizacao",
        "conclusao"}
CAMPOS = {
    "projeto": {"nome", "repositorio", "branch", "commit_base", "pr"},
    "escopo": {"autorizado", "fora_do_escopo", "autorizacao_registrada_em"},
    "execucao": {"comando", "onde", "status", "tentativas", "ambiente",
                 "numeros", "artefatos"},
    "artefato": {"caminho", "sha256", "tamanho_bytes"},
    "conclusao": {"status", "resumo"},
}
MAX_REPORT_BYTES = 5 * 1024 * 1024

# Espelha os padrões de src/lume_fabrica/security.py (ferramenta standalone,
# sem importar o pacote). Valores fictícios de exemplo não contam.
SEGREDO = re.compile(
    r"(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|[rs]k_live_[A-Za-z0-9]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|(?i:Bearer)\s+[A-Za-z0-9_\-.]{20,}"
    r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)")
_ATRIBUICAO_SEGREDO = re.compile(
    r"""(?ix)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|
        client[_-]?secret|secret|password|passwd|senha|token|private[_-]?key)
        \s*[:=]\s*(?:"([^"\s]{8,})"|'([^'\s]{8,})'|([A-Za-z0-9_\-./+=]{12,}))""")
_PLACEHOLDER = re.compile(
    r"(?i)^(x+|\*+|changeme|change-me|example|exemplo|placeholder|your[-_ ].*|"
    r"<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|null|none|true|false|test|dummy|fake|"
    r"pendente|ausente|nenhum.*)$")


def _texto(valor: object) -> bool:
    return isinstance(valor, str) and bool(valor.strip())


def _texto_ou_nulo(erros: list[str], campo: str, valor: object) -> None:
    if valor is not None and not isinstance(valor, str):
        erros.append(f"{campo} deve ser texto ou null")


def _lista_textos(erros: list[str], campo: str, valor: object,
                  *, nao_vazia: bool = False) -> None:
    if not isinstance(valor, list) or (nao_vazia and not valor) or \
            (isinstance(valor, list)
             and any(not _texto(item) for item in valor)):
        sufixo = " não vazia" if nao_vazia else ""
        erros.append(f"{campo} deve ser lista{sufixo} de textos não vazios")


def _desconhecidos(erros: list[str], campo: str, dados: dict) -> None:
    extras = set(dados) - CAMPOS[campo]
    if extras:
        erros.append(f"{campo}: campos desconhecidos: {sorted(extras)}")


def _tem_segredo(dados: dict) -> bool:
    # Varre cada texto cru (não o JSON serializado, cujos escapes de aspas
    # esconderiam atribuições como api_key = "...").
    textos: list[str] = []

    def coletar(valor: object) -> None:
        if isinstance(valor, str):
            textos.append(valor)
        elif isinstance(valor, dict):
            for chave, item in valor.items():
                coletar(chave)
                coletar(item)
        elif isinstance(valor, list):
            for item in valor:
                coletar(item)

    coletar(dados)
    for texto in textos:
        if SEGREDO.search(texto):
            return True
        for match in _ATRIBUICAO_SEGREDO.finditer(texto):
            valor = next(g for g in match.groups() if g is not None)
            if not _PLACEHOLDER.match(valor.strip()):
                return True
    return False


def validar(dados: object) -> list[str]:
    erros: list[str] = []
    if not isinstance(dados, dict):
        return ["raiz deve ser um objeto JSON"]
    extras = set(dados) - TOPO
    if extras:
        erros.append(f"campos desconhecidos: {sorted(extras)}")
    for campo in ("versao_schema", "projeto", "escopo", "execucoes",
                  "limitacoes", "conclusao"):
        if campo not in dados:
            erros.append(f"campo obrigatório ausente: {campo}")
    versao = dados.get("versao_schema")
    if isinstance(versao, bool) or versao != 1:
        erros.append("versao_schema deve ser 1")
    ficticio = dados.get("exemplo_ficticio", False)
    if not isinstance(ficticio, bool):
        erros.append("exemplo_ficticio deve ser booleano")
        ficticio = False
    custo = dados.get("custo_brl", 0)
    if isinstance(custo, bool) or not isinstance(custo, (int, float)) \
            or not math.isfinite(custo) or custo < 0:
        erros.append("custo_brl deve ser número finito >= 0")
    _texto_ou_nulo(erros, "executor", dados.get("executor"))
    _texto_ou_nulo(erros, "proxima_operacao_autorizacao",
                   dados.get("proxima_operacao_autorizacao"))
    if "arquivos_alterados" in dados:
        _lista_textos(erros, "arquivos_alterados", dados["arquivos_alterados"])
    if "falhas_pre_existentes" in dados:
        _lista_textos(erros, "falhas_pre_existentes",
                      dados["falhas_pre_existentes"])
    data_hora = dados.get("data_hora")
    if data_hora is not None:
        try:
            parsed = datetime.fromisoformat(
                str(data_hora).replace("Z", "+00:00")) \
                if isinstance(data_hora, str) else None
        except ValueError:
            parsed = None
        if parsed is None or parsed.tzinfo is None:
            erros.append("data_hora deve ser ISO 8601 com fuso horário")

    projeto = dados.get("projeto")
    if not isinstance(projeto, dict):
        erros.append("projeto deve ser objeto")
    else:
        _desconhecidos(erros, "projeto", projeto)
        for campo in ("nome", "repositorio", "branch"):
            if not _texto(projeto.get(campo)):
                erros.append(f"projeto.{campo} obrigatório")
        repo = projeto.get("repositorio")
        if _texto(repo) and not re.fullmatch(r"[^/\s]+/[^/\s]+", repo):
            erros.append("projeto.repositorio deve ser owner/repo")
        _texto_ou_nulo(erros, "projeto.commit_base", projeto.get("commit_base"))
        pr = projeto.get("pr")
        if pr is not None and (isinstance(pr, bool)
                               or not isinstance(pr, int) or pr < 1):
            erros.append("projeto.pr deve ser inteiro >= 1 ou null")

    escopo = dados.get("escopo")
    if not isinstance(escopo, dict):
        erros.append("escopo deve ser objeto")
    else:
        _desconhecidos(erros, "escopo", escopo)
        _lista_textos(erros, "escopo.autorizado", escopo.get("autorizado"),
                      nao_vazia=True)
        _lista_textos(erros, "escopo.fora_do_escopo",
                      escopo.get("fora_do_escopo"))
        _texto_ou_nulo(erros, "escopo.autorizacao_registrada_em",
                       escopo.get("autorizacao_registrada_em"))

    execucoes = dados.get("execucoes")
    if not isinstance(execucoes, list) or not execucoes:
        erros.append("execucoes deve ser lista não vazia")
        execucoes = []
    for i, ex in enumerate(execucoes):
        if not isinstance(ex, dict):
            erros.append(f"execucoes[{i}] deve ser objeto")
            continue
        _desconhecidos(erros, "execucao", ex)
        if not _texto(ex.get("comando")):
            erros.append(f"execucoes[{i}].comando obrigatório")
        if ex.get("onde") not in ONDE:
            erros.append(f"execucoes[{i}].onde inválido: {ex.get('onde')!r}")
        if ex.get("status") not in STATUS:
            erros.append(f"execucoes[{i}].status inválido: {ex.get('status')!r}")
        tent = ex.get("tentativas", 0)
        if isinstance(tent, bool) or not isinstance(tent, int) or tent < 0:
            erros.append(f"execucoes[{i}].tentativas deve ser inteiro >= 0")
        elif ex.get("status") == "provado" and tent < 1:
            erros.append(f"execucoes[{i}] 'provado' sem tentativa registrada")
        _texto_ou_nulo(erros, f"execucoes[{i}].ambiente", ex.get("ambiente"))
        _texto_ou_nulo(erros, f"execucoes[{i}].numeros", ex.get("numeros"))
        if "artefatos" in ex:
            _lista_textos(erros, f"execucoes[{i}].artefatos", ex["artefatos"])

    artefato = dados.get("artefato")
    if artefato is not None:
        if not isinstance(artefato, dict):
            erros.append("artefato deve ser objeto ou null")
        else:
            _desconhecidos(erros, "artefato", artefato)
            _texto_ou_nulo(erros, "artefato.caminho", artefato.get("caminho"))
            sha = artefato.get("sha256")
            if sha is not None and not (
                    isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
                erros.append("artefato.sha256 deve ter 64 hex minúsculos")
            tamanho = artefato.get("tamanho_bytes")
            if tamanho is not None and (isinstance(tamanho, bool)
                                        or not isinstance(tamanho, int)
                                        or tamanho < 0):
                erros.append("artefato.tamanho_bytes deve ser inteiro >= 0 ou null")
            if (sha is not None or tamanho is not None) \
                    and not _texto(artefato.get("caminho")):
                erros.append("artefato com sha256/tamanho exige caminho")

    _lista_textos(erros, "limitacoes", dados.get("limitacoes"), nao_vazia=True)

    conclusao = dados.get("conclusao")
    if not isinstance(conclusao, dict) or conclusao.get("status") not in STATUS:
        erros.append("conclusao.status inválido")
    else:
        _desconhecidos(erros, "conclusao", conclusao)
        if not _texto(conclusao.get("resumo")):
            erros.append("conclusao.resumo obrigatório")
    # Coerência: conclusão 'provado' exige ao menos uma execução provada,
    # e exemplo fictício nunca é evidência de execução real.
    if ficticio and (isinstance(conclusao, dict)
                     and conclusao.get("status") == "provado"
                     or any(isinstance(e, dict) and e.get("status") == "provado"
                            for e in execucoes)):
        erros.append("exemplo_ficticio não pode ter status 'provado'")
    if isinstance(conclusao, dict) and conclusao.get("status") == "provado":
        if not any(isinstance(e, dict) and e.get("status") == "provado"
                   for e in execucoes):
            erros.append("conclusao 'provado' sem nenhuma execução 'provado'")

    if _tem_segredo(dados):
        erros.append("padrão de possível segredo encontrado — remover antes de salvar")
    return erros


def _sem_duplicados(pares: list) -> dict:
    resultado = {}
    for chave, valor in pares:
        if chave in resultado:
            raise ValueError(f"chave JSON duplicada: {chave}")
        resultado[chave] = valor
    return resultado


def _constante_invalida(nome: str):
    # NaN/Infinity não são JSON válido nem evidência de custo.
    raise ValueError(f"constante JSON inválida: {nome}")


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    ok = True
    for nome in argv:
        try:
            caminho = Path(nome)
            if caminho.stat().st_size > MAX_REPORT_BYTES:
                raise ValueError(f"relatório excede {MAX_REPORT_BYTES} bytes")
            dados = json.loads(caminho.read_text(encoding="utf-8"),
                               object_pairs_hook=_sem_duplicados,
                               parse_constant=_constante_invalida)
        except (OSError, ValueError) as exc:
            print(f"{nome}: ERRO de leitura/JSON: {exc}")
            ok = False
            continue
        erros = validar(dados)
        if erros:
            ok = False
            print(f"{nome}: INVÁLIDO")
            for erro in erros:
                print(f"  - {erro}")
        else:
            print(f"{nome}: válido")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
