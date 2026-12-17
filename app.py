# -*- coding: utf-8 -*-
"""
BiblioNimbus — sistema de biblioteca (demo propositalmente vulneravel).
Stack: Python 3 / Flask + SQLite. Porta 7003.

NAO USE EM PRODUCAO. Vulnerabilidades intencionais para testes SAST/SCA/DAST.
Codigo dividido em modulos (biblio/*) para expor fluxos de taint cross-file:
  - fonte nos blueprints (biblio/web.py, biblio/api.py)
  - sinks de SQL em biblio/db.py
  - cripto/JWT fracos em biblio/security.py
"""
import os

from flask import Flask

from biblio import db
from biblio.web import web
from biblio.api import api


def create_app():
    app = Flask(__name__)
    # VULN (CWE-798): segredo de sessao hardcoded.
    app.secret_key = "biblionimbus-super-secret-key-2024"
    app.teardown_appcontext(db.close)
    app.register_blueprint(web)
    app.register_blueprint(api)
    return app


app = create_app()

if __name__ == "__main__":
    db.init_db()
    os.makedirs(os.path.join(os.path.dirname(__file__), "covers"), exist_ok=True)
    # debug=False: o vazamento de traceback fica ESCOPADO ao endpoint /debug,
    # evitando afogar o DAST em erros verbosos duplicados (licao aprendida).
    app.run(host="0.0.0.0", port=7003, debug=False)
