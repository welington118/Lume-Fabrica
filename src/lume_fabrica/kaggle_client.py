"""Cliente Kaggle (preparação local Lume-Fabrica) — stdlib, sem dependências.

Contrato (docs Kaggle, conferido 2026-12-21): base https://www.kaggle.com/api/v1,
auth Bearer via env KAGGLE_API_TOKEN. Token nunca é logado nem aparece em
repr/erros. Transporte injetável p/ testes mock offline; nenhuma chamada real
é feita pelos testes. Somente GETs idempotentes nesta etapa (leitura);
push/execução de kernel ficam fora até secret + autorização de Welington.

Endurecimento 2026-12-21 (auditoria local, sem rede):
- redirect só p/ a mesma origem https://www.kaggle.com (o urllib, por
  padrão, copia o header Authorization p/ qualquer host de redirect);
- corpo de resposta com teto (anti-OOM) e corpo de erro nunca lido;
- token com whitespace interno/controle é recusado (anti header-injection);
- HTTP 429 nunca é retentado (inclusive se o transporte levantar
  HTTPError), Retry-After é exposto ao chamador sem retry automático;
- erro de verificação de certificado TLS não é retentado;
- timeout/max_retries/page_size com tetos; backoff com jitter;
- proxy de ambiente ignorado; verificação TLS explícita.
- resposta JSON estrita (sem NaN/Infinity, sem chave duplicada, sem
  aninhamento que estoure a pilha), itens da lista devem ser objetos;
- token só ASCII imprimível com teto; `mine` deve ser bool;
  sleep/jitter chamáveis e jitter finito com teto de espera.
- path interno validado por allowlist (sem "../", query, fragmento
  ou controle); Location de redirect malformado (ex.: IPv6 inválido)
  é recusado como HTTPError, nunca ValueError cru.
"""
import json
import math
import os
import random
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = "https://www.kaggle.com/api/v1"
_ALLOWED_HOST = "www.kaggle.com"
MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 120
MAX_RETRIES_CAP = 5
MAX_PAGE_SIZE = 100
# Retry-After acima disto em 5xx: parar e devolver ao chamador, sem dormir
# nem retentar por conta própria.
MAX_RETRY_AFTER_SECONDS = 30
MAX_TOKEN_CHARS = 512
# pageSize máximo é 100; lista muito maior que isso é resposta malformada.
MAX_LIST_ITEMS = 1000
# Teto absoluto de uma espera de retry (backoff + jitter ou Retry-After).
MAX_SLEEP_SECONDS = 30
# Path interno da API: só segmentos simples. Sem isto, um path futuro
# vindo de fora poderia escapar de /api/v1 ("../"), injetar query/
# fragmento ou controle na URL que carrega o Authorization.
_PATH_RE = re.compile(r"[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_-]*)*")


class KaggleError(Exception):
    """Erro base; mensagens nunca contêm o token."""

    def __init__(self, message, retry_after=None):
        super().__init__(message)
        self.retry_after = retry_after


class KaggleAuthError(KaggleError):
    pass


class KaggleRateLimitError(KaggleError):
    pass


class KaggleOfflineError(KaggleError):
    pass


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Segue redirect apenas p/ https://www.kaggle.com (mesma origem).

    Sem isto, o handler padrão do urllib repassa todos os headers —
    incluindo Authorization: Bearer — p/ o host do redirect, mesmo
    cross-host ou com downgrade p/ http.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            parsed = urllib.parse.urlsplit(newurl)
        except ValueError:  # ex.: IPv6 inválido no Location
            raise urllib.error.HTTPError(
                req.full_url, code, "redirect p/ origem não permitida recusado", headers, fp
            ) from None
        try:
            port = parsed.port
        except ValueError:  # porta inválida/fora de faixa no Location
            port = -1
        same_origin = (
            parsed.scheme == "https"
            and parsed.hostname == _ALLOWED_HOST
            and parsed.username is None
            and parsed.password is None
            and port in (None, 443)
        )
        if not same_origin:
            raise urllib.error.HTTPError(
                req.full_url, code, "redirect p/ origem não permitida recusado", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_limited(stream):
    body = stream.read(MAX_BODY_BYTES + 1)
    if len(body) > MAX_BODY_BYTES:
        raise KaggleError(f"resposta Kaggle excede {MAX_BODY_BYTES} bytes; abortada")
    return body


def _urllib_transport(method, url, headers, timeout):
    request = urllib.request.Request(url, method=method, headers=headers)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),  # ignora proxy vindo do ambiente
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _SameOriginRedirectHandler(),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, _read_limited(response), dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        # Corpo de erro nunca é lido (pode ser gigante / ecoar dados);
        # só status + headers (Retry-After) interessam.
        try:
            return exc.code, b"", dict(exc.headers.items()) if exc.headers else {}
        finally:
            exc.close()


def _parse_retry_after(headers):
    """Retry-After em segundos (forma inteira). Data HTTP não é parseada."""
    if not headers:
        return None
    value = None
    if hasattr(headers, "items"):
        for key, val in headers.items():
            if str(key).lower() == "retry-after":
                value = val
                break
    if value is None:
        return None
    try:
        seconds = int(str(value).strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, 86400)


def _validate_token(token):
    if token is None:
        token = os.environ.get("KAGGLE_API_TOKEN", "")
    if not isinstance(token, str):
        raise TypeError("token deve ser str")
    limpo = token.strip()
    token = limpo
    if len(token) > MAX_TOKEN_CHARS:
        raise KaggleAuthError("KAGGLE_API_TOKEN maior que o teto local; recusado")
    if any(not 0x21 <= ord(ch) <= 0x7E for ch in token):
        # Sem ecoar o valor: ele é o secret. Não-ASCII quebraria a
        # codificação do header Authorization mais adiante.
        raise KaggleAuthError("KAGGLE_API_TOKEN fora de ASCII imprimível; recusado")
    return token


def _strict_json_loads(body):
    """JSON estrito: sem NaN/Infinity (inclusive 1e999), sem chave
    duplicada (a última venceria em silêncio) e sem estourar a pilha."""

    def reject_constant(name):
        raise ValueError(f"constante JSON inválida: {name}")

    def finite_float(text):
        value = float(text)
        if not math.isfinite(value):
            raise ValueError("número JSON fora da faixa finita")
        return value

    def no_duplicate_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("chave JSON duplicada na resposta")
            obj[key] = value
        return obj

    return json.loads(
        bytes(body).decode("utf-8"),
        parse_constant=reject_constant,
        parse_float=finite_float,
        object_pairs_hook=no_duplicate_keys,
    )


class KaggleClient:
    __slots__ = ("_token", "_transport", "_timeout", "_max_retries", "_sleep", "_jitter")

    def __init__(
        self,
        token=None,
        transport=None,
        timeout=30,
        max_retries=2,
        sleep=time.sleep,
        jitter=None,
    ):
        validado = _validate_token(token)
        self._token = validado
        self._transport = transport or _urllib_transport
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise TypeError("timeout deve ser número")
        if not 0 < timeout <= MAX_TIMEOUT_SECONDS:
            raise ValueError(f"timeout deve estar em (0, {MAX_TIMEOUT_SECONDS}] segundos")
        self._timeout = timeout
        if isinstance(max_retries, bool) or not isinstance(max_retries, int):
            raise TypeError("max_retries deve ser int")
        self._max_retries = min(max(0, max_retries), MAX_RETRIES_CAP)
        if not callable(sleep):
            raise TypeError("sleep deve ser chamável")
        if jitter is not None and not callable(jitter):
            raise TypeError("jitter deve ser chamável")
        self._sleep = sleep
        self._jitter = jitter if jitter is not None else (
            lambda backoff: random.uniform(0, min(1.0, backoff * 0.25))
        )

    def __repr__(self):
        return f"KaggleClient(authenticated={bool(self._token)})"

    def _backoff_sleep(self, attempt, retry_after=None):
        backoff = min(2 ** attempt, 8)
        extra = self._jitter(backoff)
        if isinstance(extra, bool) or not isinstance(extra, (int, float)) \
                or not math.isfinite(extra):
            raise ValueError("jitter retornou valor não finito")
        delay = backoff + max(0.0, extra)
        if retry_after is not None:
            delay = max(delay, retry_after)
        # Jitter defeituoso não pode travar a fábrica por horas.
        self._sleep(min(delay, MAX_SLEEP_SECONDS))

    def _get_json(self, path, params=None):
        if not self._token:
            raise KaggleAuthError("KAGGLE_API_TOKEN ausente (secret pendente de Welington)")
        if not isinstance(path, str) or not _PATH_RE.fullmatch(path):
            raise ValueError("path Kaggle fora do formato interno permitido; recusado")
        url = f"{BASE_URL}/{path}"
        if params:
            url += "?" + urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None}
            )
        base_headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "User-Agent": "Lume-Fabrica-KaggleClient/0.1",
        }
        attempt = 0
        while True:
            try:
                # Cópia por tentativa: transporte não pode mutar o
                # Authorization das tentativas seguintes.
                result = self._transport("GET", url, dict(base_headers), self._timeout)
            except urllib.error.HTTPError as exc:
                # Transporte que levanta em vez de retornar: tratar pelo
                # status, p/ um 429 nunca cair no retry de "offline".
                status, body, resp_headers = exc.code, b"", exc.headers or {}
                exc.close()
            except ssl.SSLCertVerificationError as exc:
                raise KaggleError(
                    "falha de verificação de certificado TLS do Kaggle; sem retry"
                ) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt < self._max_retries:
                    attempt += 1
                    self._backoff_sleep(attempt)
                    continue
                raise KaggleOfflineError(
                    f"sem conexão com Kaggle após {attempt + 1} tentativas"
                ) from exc
            else:
                if not isinstance(result, (tuple, list)) or len(result) not in (2, 3):
                    raise KaggleError("transporte retornou resultado malformado")
                status, body = result[0], result[1]
                resp_headers = result[2] if len(result) == 3 else {}
                if isinstance(status, bool) or not isinstance(status, int):
                    raise KaggleError("transporte retornou status malformado")
                if not isinstance(body, (bytes, bytearray)):
                    raise KaggleError("transporte retornou corpo malformado")
                if len(body) > MAX_BODY_BYTES:
                    raise KaggleError(
                        f"resposta Kaggle excede {MAX_BODY_BYTES} bytes; abortada"
                    )
            if status == 200:
                try:
                    return _strict_json_loads(body)
                except (ValueError, UnicodeDecodeError, RecursionError) as exc:
                    raise KaggleError("resposta Kaggle não é JSON válido") from exc
            if status in (401, 403):
                raise KaggleAuthError(f"Kaggle recusou autenticação (HTTP {status})")
            if status == 429:
                # Hard stop: nunca retentar 429 automaticamente.
                raise KaggleRateLimitError(
                    "Kaggle rate limit (HTTP 429); parar e esperar",
                    retry_after=_parse_retry_after(resp_headers),
                )
            if status >= 500:
                retry_after = _parse_retry_after(resp_headers)
                if retry_after is not None and retry_after > MAX_RETRY_AFTER_SECONDS:
                    raise KaggleError(
                        f"Kaggle HTTP {status} com Retry-After {retry_after}s "
                        "acima do limite local; parar",
                        retry_after=retry_after,
                    )
                if attempt < self._max_retries:
                    attempt += 1
                    self._backoff_sleep(attempt, retry_after=retry_after)
                    continue
            raise KaggleError(f"Kaggle HTTP {status} em GET {path}")

    @staticmethod
    def _validate_list_args(mine, search, page_size):
        if not isinstance(mine, bool):
            # mine="false" (string) é truthy e filtraria ao contrário.
            raise TypeError("mine deve ser bool")
        if search is not None:
            if not isinstance(search, str):
                raise TypeError("search deve ser str ou None")
            if len(search) > 200:
                raise ValueError("search excede 200 caracteres")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in search):
                raise ValueError("search com caractere de controle; recusado")
        if isinstance(page_size, bool) or not isinstance(page_size, int):
            raise TypeError("page_size deve ser int")
        return min(max(1, page_size), MAX_PAGE_SIZE)

    @staticmethod
    def _validate_list_result(data, path):
        if not isinstance(data, list):
            raise KaggleError(f"{path}: esperado lista")
        if len(data) > MAX_LIST_ITEMS:
            raise KaggleError(f"{path}: lista maior que o teto local")
        if any(not isinstance(item, dict) for item in data):
            raise KaggleError(f"{path}: item não é objeto")
        return data

    def list_kernels(self, mine=True, search=None, page_size=20):
        page_size = self._validate_list_args(mine, search, page_size)
        params = {"pageSize": page_size, "search": search}
        if mine:
            params["group"] = "profile"
        return self._validate_list_result(
            self._get_json("kernels/list", params), "kernels/list")

    def list_datasets(self, mine=True, search=None, page_size=20):
        page_size = self._validate_list_args(mine, search, page_size)
        params = {"pageSize": page_size, "search": search}
        if mine:
            params["group"] = "my"
        return self._validate_list_result(
            self._get_json("datasets/list", params), "datasets/list")
