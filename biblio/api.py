# -*- coding: utf-8 -*-
"""
Blueprint de API JSON autenticada por JWT (Bearer). Replica o padrao do
banking-web: emissor de token estilo OAuth2 password, JWT com segredo fraco
que aceita alg:none, superficie autenticada e nao autenticada, 2+ usuarios.
Cobre itens da OWASP API Security Top 10 (BOLA, Broken Auth, Excessive Data,
BFLA, Improper Inventory).
"""
from flask import Blueprint, request, jsonify

from . import db
from . import security

api = Blueprint("api", __name__)


def _claims():
    authz = request.headers.get("Authorization", "")
    if authz.lower().startswith("bearer "):
        authz = authz[7:].strip()
    return security.verify(authz) if authz else None


# API2 Broken Auth: grant password, SEM MFA, senha SQL-injetavel (db.authenticate),
# token forjavel (segredo fraco + alg:none em security.verify).
@api.route("/api/token", methods=["POST"])
def token():
    u = request.form.get("username") or (request.json or {}).get("username")
    p = request.form.get("password") or (request.json or {}).get("password")
    row = db.authenticate(u, p)
    if not row:
        return jsonify(error="invalid_grant"), 401
    tok = security.issue(row["id"], row["username"], row["role"])
    return jsonify(access_token=tok, token_type="bearer", role=row["role"])


# CWE-200: vaza segredos (inclusive o de assinatura do JWT) sem auth.
@api.route("/api/config")
def config():
    return jsonify(app="BiblioNimbus", jwt_secret=security.JWT_SECRET,
                   db_path=db.DB)


# API3 Excessive Data Exposure: devolve o proprio registro com hash da senha.
@api.route("/api/me")
def me():
    c = _claims()
    if not c:
        return jsonify(error="unauthorized"), 401
    row = db.get_user_full(c.get("sub"))
    return jsonify(dict(row)) if row else (jsonify(error="not found"), 404)


# API1 BOLA: emprestimo de qualquer usuario por id, sem checar dono.
@api.route("/api/loans/<int:loan_id>")
def loan(loan_id):
    c = _claims()
    if not c:
        return jsonify(error="unauthorized"), 401
    row = db.find_loan(loan_id)
    return jsonify(dict(row)) if row else (jsonify(error="not found"), 404)


# API1 BOLA + Excessive Data: qualquer usuario por id, com hash da senha.
@api.route("/api/users/<int:user_id>")
def user(user_id):
    c = _claims()
    if not c:
        return jsonify(error="unauthorized"), 401
    row = db.get_user_full(user_id)
    return jsonify(dict(row)) if row else (jsonify(error="not found"), 404)


# API5 BFLA: funcao de admin (promover papel) chamavel por qualquer token.
@api.route("/api/admin/users/<int:user_id>/role", methods=["POST"])
def set_role(user_id):
    c = _claims()
    if not c:
        return jsonify(error="unauthorized"), 401
    role = request.args.get("role", "admin")
    db.set_role(user_id, role)  # sem checar se o chamador e admin
    return jsonify(status="ok", user_id=user_id, role=role)


# API9 Improper Inventory: endpoint "interno" exposto, despeja todos os hashes.
@api.route("/api/internal/users")
def internal_users():
    c = _claims()
    if not c:
        return jsonify(error="unauthorized"), 401
    return jsonify([dict(r) for r in db.all_users()])
