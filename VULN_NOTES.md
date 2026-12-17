# VULN_NOTES — BiblioNimbus (python-library) — INTERNO

> Alvo propositalmente vulneravel (SAST/SCA/DAST). Marca neutra. Rodar somente local.
> **Nao usar em producao. Nao expor a internet.**

## Como rodar
```bash
cd python-library
python -m venv .venv && .venv/Scripts/pip install flask pyyaml requests   # (ou requirements.txt)
.venv/Scripts/python app.py            # sobe em http://localhost:7003
```
Porta **7003**. Banco SQLite `library.db` (recriado no boot se ausente).

## Usuarios de teste
| usuario | senha    | papel |
|---------|----------|-------|
| demo    | demo123  | user  |
| alice   | alice123 | user  |
| bob     | bob123   | user  |
| admin   | admin123 | admin |

## Estrutura (modularizada para fluxos cross-file)
- `app.py` — factory, registra blueprints, `db.init_db()`.
- `biblio/web.py` — blueprint HTML (fontes: `request.*`).
- `biblio/api.py` — blueprint API JSON autenticada por JWT.
- `biblio/db.py` — **sinks de SQL** (concatenacao).
- `biblio/security.py` — MD5 fraco + JWT quebrado (segredo fraco, aceita `alg:none`).
- `templates/*.html` — UI (Jinja2; XSS via `|safe` nos campos vulneraveis).

## Vulnerabilidades

| # | Vulnerabilidade | CWE | OWASP | Arquivo(s) / sink | PoC | Detectavel por |
|---|-----------------|-----|-------|-------------------|-----|----------------|
| 1 | SQLi login (bypass) **cross-file** | CWE-89 | A03 | `web.py:login` -> `db.py:authenticate` | `POST /login username=admin' -- &password=x` -> 302 /dashboard | SAST, DAST |
| 2 | SQLi busca (boolean/UNION/**error-based**) **cross-file** | CWE-89 | A03 | `web.py:search` -> `db.py:search_books` | `/search?q=x'` mostra erro SQLite; `q=zzz%' UNION SELECT id,username,password_md5,role,1 FROM users -- ` dumpa hashes | SAST, DAST |
| 3 | XSS armazenado (resenhas) **cross-file** | CWE-79 | A03 | `web.py:book` -> `db.py:add_review` -> `templates/book.html` `|safe` | `POST /book/1 texto=<script>alert(1)</script>` e recarregar | SAST, DAST |
| 4 | XSS refletido (busca) | CWE-79 | A03 | `templates/search.html` `{{ q|safe }}` | `/search?q=<img src=x onerror=alert(1)>` | DAST |
| 5 | SSTI (+RCE) | CWE-1336 | A03 | `web.py:greet` `render_template_string` | `/greet?name={{7*7}}` -> 49; RCE `{{cycler.__init__.__globals__.os.popen('id').read()}}` | SAST, DAST |
| 6 | IDOR / BOLA emprestimo | CWE-639 | A01 | `web.py:book`, `api.py:loan`, `db.py:find_loan` | `GET /api/loans/5` (token de outro) | DAST |
| 7 | Mass Assignment (escalada) **cross-file** | CWE-915 | A04/A08 | `web.py:profile` -> `db.py:update_profile`; `api.py:set_role` | `POST /profile role=admin` | SAST, DAST |
| 8 | JWT quebrado (alg:none + segredo fraco) | CWE-347 | A07/API2 | `security.py:verify` | token `{"alg":"none"}` sem assinatura aceito em `/api/me` | SAST, DAST |
| 9 | Excessive Data Exposure | CWE-200 | API3 | `api.py:me,user,internal_users` -> `db.py:get_user_full` | `/api/users/4` retorna `password_md5` | DAST |
| 10 | BFLA (funcao de admin) | CWE-862 | API5 | `api.py:set_role` | `POST /api/admin/users/2/role?role=admin` com token comum | DAST |
| 11 | Improper Inventory | CWE-668 | API9 | `api.py:internal_users` | `/api/internal/users` despeja todos os hashes | DAST |
| 12 | Desserializacao YAML | CWE-502 | A08 | `web.py:import_yaml` (`yaml.Loader`) | `POST /import/yaml` `!!python/object/apply:os.system ["id"]` | SAST |
| 13 | Desserializacao pickle | CWE-502 | A08 | `web.py:import_pickle` | payload com `__reduce__` | SAST |
| 14 | SSRF | CWE-918 | A10 | `web.py:fetch` | `/fetch?url=http://169.254.169.254/...` | DAST |
| 15 | Path Traversal | CWE-22 | A01 | `web.py:cover` (`send_file`) | `/cover?file=..%2f..%2fapp.py` | DAST |
| 16 | Command Injection | CWE-78 | A03 | `web.py:convert` (`shell=True`) | `/convert?fmt=txt;whoami` | SAST, DAST |
| 17 | Segredo hardcoded (secret_key + jwt) | CWE-798 | A02 | `app.py`, `security.py` `JWT_SECRET`; vaza em `/api/config` | `GET /api/config` | SAST |
| 18 | Cripto fraca (MD5 sem sal) | CWE-327 | A02 | `security.py:md5_hex` | senhas em MD5 | SAST |
| 19 | Erro verboso ESCOPADO | CWE-209 | A05 | `web.py:debug` (unico endpoint); `debug=False` global | `GET /debug?value=abc` vaza traceback; demais rotas 404/500 limpos | DAST |
| 20 | Code Injection (eval) | CWE-95 | A03 | `web.py:calc` -> `sinks.py:do_eval` | `/calc?expr=__import__('os').system('id')` (verificado 7*6=42) | SAST |
| 21 | Code Injection (exec) | CWE-95 | A03 | `web.py:run_code` -> `sinks.py:do_exec` | `POST /run` codigo Python | SAST |
| 22 | Aleatoriedade insegura | CWE-330 | A02 | `web.py:token` -> `sinks.py:weak_token` | `/token` (verificado) | SAST |
| 23 | ReDoS (regex do cliente) | CWE-1333 | A05 | `web.py:match` -> `sinks.py:regex_match` | `/match?pattern=(a%2B)%2B$&subject=aaaa!` (verificado) | SAST |
| 24 | XXE (lxml) | CWE-611 | A05 | `web.py:xml` -> `sinks.py:parse_xml` | `POST /xml` XML com entidade externa | SAST |
| 25 | Open Redirect | CWE-601 | A01 | `web.py:go` (`redirect`) | `/go?url=https://evil.example` (verificado 302) | DAST |
| 26 | Cripto fraca (chave estatica) | CWE-327 | A02 | `web.py:encrypt` -> `sinks.py:weak_cipher` | `/encrypt?data=x` (verificado) | SAST |
| 27 | Path Traversal (tar slip) | CWE-22 | A01 | `sinks.py:extract_tar` (`tarfile.extractall`) | tar com membros `../` | SAST |

**Fluxos cross-file (SAST taint):** #1, #2, #3, #7 (blueprint -> `db.py`/template) + #20-24,26 (`web.py` -> `sinks.py`).

## Dependencias vulneraveis (SCA — `requirements.txt`)
> As versoes pinadas sao lidas pelo SCA; o runtime usa o que estiver no `.venv`.

| Dependencia | Versao | CVE exemplo |
|-------------|--------|-------------|
| Flask | 1.1.1 | deps transitivas desatualizadas |
| Jinja2 | 2.10 | CVE-2020-28493 (ReDoS) |
| PyYAML | 5.1 | CVE-2020-1747 / CVE-2020-14343 (load inseguro) |
| requests | 2.19.1 | CVE-2018-18074 |
| Werkzeug | 0.16.1 | CVE-2020-28724 / CVE-2019-14806 |
| itsdangerous | 1.1.0 | — |
| MarkupSafe | 1.1.1 | — |
| lxml | 4.4.0 | CVE-2021-43818 / CVE-2018-19787 |
| urllib3 | 1.24.1 | CVE-2019-11324 / CVE-2020-26137 |
| cryptography | 2.3 | CVE-2018-10903 |
| paramiko | 2.4.1 | CVE-2018-7750 |
| Pillow | 6.2.0 | CVE-2020-5310 / CVE-2020-5313 |
