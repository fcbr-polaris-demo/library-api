# -*- coding: utf-8 -*-
"""
Blueprint web (HTML renderizado). Login por sessao/cookie + area autenticada
+ endpoints publicos. As fontes de dados (request.*) chegam aqui e sao
propagadas para os sinks em biblio/db.py (fluxos cross-file para o SAST).
"""
import os
import pickle
import subprocess
import traceback

import requests
import yaml
from flask import (Blueprint, request, render_template, render_template_string,
                   redirect, session, send_file, Response, url_for)

from . import db
from . import sinks

web = Blueprint("web", __name__)


def current_user():
    uid = session.get("uid")
    return db.get_user(uid) if uid else None


# ---------------- publico ----------------
@web.route("/")
def index():
    return render_template("index.html", user=current_user(),
                           books=db.search_books(""))


# VULN (CWE-89 cross-file): fonte = request.form -> sink = db.authenticate().
# Bypass boolean: username=admin' --  (senha ignorada).
@web.route("/login", methods=["POST"])
def login():
    u = request.form.get("username", "")
    p = request.form.get("password", "")
    row = db.authenticate(u, p)
    if row:
        session["uid"] = row["id"]
        session["role"] = row["role"]
        return redirect(url_for("web.dashboard"))
    return render_template("index.html", user=None, books=db.search_books(""),
                           error="Credenciais invalidas")


@web.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("web.index"))


# ---------------- area autenticada ----------------
@web.route("/dashboard")
def dashboard():
    user = current_user()
    if not user:
        return redirect(url_for("web.index"))
    loans = db.loans_for_user(user["username"])
    return render_template("dashboard.html", user=user, loans=loans)


# VULN (CWE-915 Mass Assignment cross-file): a view aceita `role` do form e
# repassa a db.update_profile() sem allow-list -> escalada para admin.
@web.route("/profile", methods=["GET", "POST"])
def profile():
    user = current_user()
    if not user:
        return redirect(url_for("web.index"))
    saved = False
    if request.method == "POST":
        email = request.form.get("email", user["email"])
        role = request.form.get("role", user["role"])  # <-- mass assignment
        db.update_profile(user["id"], email, role)
        session["role"] = role
        user = db.get_user(user["id"])
        saved = True
    return render_template("profile.html", user=user, saved=saved)


# ---------------- catalogo ----------------
# VULN (CWE-89 cross-file): fonte = request.args['q'] -> sink = db.search_books().
# Detectavel: UNION visivel na tabela + error-based (mensagem do SQLite exibida).
@web.route("/search")
def search():
    q = request.args.get("q", "")
    rows, db_error = [], None
    if q:
        try:
            rows = db.search_books(q)
        except Exception as e:
            db_error = str(e)  # VULN (CWE-209): erro de SQL exibido SO nesta pagina
    return render_template("search.html", user=current_user(), q=q,
                           rows=rows, db_error=db_error)


# VULN (CWE-639 IDOR): livro por id + reviews. POST de review = XSS armazenado
# (texto renderizado com |safe no template).
@web.route("/book/<int:book_id>", methods=["GET", "POST"])
def book(book_id):
    if request.method == "POST":
        autor = request.form.get("autor", "anon")
        texto = request.form.get("texto", "")
        db.add_review(book_id, autor, texto)  # armazenado verbatim
        return redirect(url_for("web.book", book_id=book_id))
    b = db.get_book(book_id)
    if not b:
        return Response("nao encontrado", status=404)
    return render_template("book.html", user=current_user(), b=b,
                           reviews=db.reviews_for_book(book_id))


# VULN (SSTI CWE-1336 + XSS refletido CWE-79): input vira template.
@web.route("/greet")
def greet():
    name = request.args.get("name", "visitante")
    tpl = "<p>Ola, " + name + "! Bem-vindo a BiblioNimbus.</p>"
    return render_template_string(tpl)


# VULN (CWE-22 Path Traversal): send_file sem contencao.
@web.route("/cover")
def cover():
    name = request.args.get("file", "")
    base = os.path.join(os.path.dirname(os.path.dirname(__file__)), "covers")
    return send_file(os.path.join(base, name))


# VULN (CWE-78 Command Injection): shell=True com input do usuario.
@web.route("/convert")
def convert():
    fmt = request.args.get("fmt", "txt")
    out = subprocess.check_output("echo convertendo catalogo para " + fmt, shell=True)
    return Response(out, mimetype="text/plain")


# VULN (CWE-918 SSRF): busca URL fornecida pelo cliente.
@web.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    try:
        r = requests.get(url, timeout=5)
        return Response(r.text[:4000], mimetype="text/plain")
    except Exception as e:
        return Response("erro: %s" % e, mimetype="text/plain")


# VULN (CWE-502): desserializacao YAML insegura.
@web.route("/import/yaml", methods=["POST"])
def import_yaml():
    data = yaml.load(request.get_data(), Loader=yaml.Loader)
    return {"ok": True, "parsed": str(data)}


# VULN (CWE-502): desserializacao pickle insegura (RCE via __reduce__).
@web.route("/import/pickle", methods=["POST"])
def import_pickle():
    obj = pickle.loads(request.get_data())
    return {"ok": True, "type": str(type(obj))}


# VULN (CWE-95 Code Injection): eval de expressao do cliente -> sinks.do_eval.
@web.route("/calc")
def calc():
    return Response("resultado=%s" % sinks.do_eval(request.args.get("expr", "1+1")),
                    mimetype="text/plain")


# VULN (CWE-95 Code Injection): exec de codigo do cliente -> sinks.do_exec.
@web.route("/run", methods=["POST"])
def run_code():
    sinks.do_exec(request.get_data(as_text=True))
    return {"ok": True}


# VULN (CWE-330 Insecure Randomness): token previsivel.
@web.route("/token")
def token():
    return {"token": sinks.weak_token()}


# VULN (CWE-1333 ReDoS): regex do cliente.
@web.route("/match")
def match():
    m = sinks.regex_match(request.args.get("pattern", ""), request.args.get("subject", ""))
    return {"match": m}


# VULN (CWE-611 XXE): parse XML com entidades externas (lxml) -> sinks.parse_xml.
@web.route("/xml", methods=["POST"])
def xml():
    return Response(sinks.parse_xml(request.get_data(as_text=True)), mimetype="text/plain")


# VULN (CWE-601 Open Redirect): redireciona para URL nao validada.
@web.route("/go")
def go():
    return redirect(request.args.get("url", "/"))


# VULN (CWE-327 Weak Crypto): "cifra" derivada de segredo estatico.
@web.route("/encrypt")
def encrypt():
    return {"cipher": sinks.weak_cipher(request.args.get("data", ""))}


# VULN (CWE-209 ESCOPADO): vazamento de traceback restrito a este endpoint.
# debug=False globalmente -> os demais erros retornam pagina limpa (sem ruido).
@web.route("/debug")
def debug():
    value = request.args.get("value", "")
    try:
        return {"parsed": int(value)}
    except Exception:
        return Response(traceback.format_exc(), status=500, mimetype="text/plain")
