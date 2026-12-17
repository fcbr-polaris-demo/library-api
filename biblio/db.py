# -*- coding: utf-8 -*-
"""
Camada de acesso a dados (SQLite).

ESTE ARQUIVO CONCENTRA OS SINKS DE SQL. As fontes de dados chegam pelos
blueprints (biblio/web.py, biblio/api.py) e sao concatenadas aqui, formando
os fluxos cross-file que o SAST deve rastrear (taint: request -> view -> db).
"""
import os
import sqlite3

from flask import g

from .security import md5_hex

DB = os.path.join(os.path.dirname(os.path.dirname(__file__)), "library.db")


def connect():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


def close(exc=None):
    d = g.pop("db", None)
    if d is not None:
        d.close()


# ---------------------------------------------------------------------------
# SINK 1 (CWE-89): autenticacao. `username` vem de web.login()/api.token().
# Concatenado direto — payload `admin' -- ` burla a senha.
# ---------------------------------------------------------------------------
def authenticate(username, password):
    h = md5_hex(password)
    sql = ("SELECT id, username, role, email FROM users "
           "WHERE username = '%s' AND password_md5 = '%s'") % (username, h)
    return connect().execute(sql).fetchone()


# ---------------------------------------------------------------------------
# SINK 2 (CWE-89): busca no catalogo. `q` vem de web.search().
# LIKE concatenado — boolean/UNION e error-based detectaveis.
# ---------------------------------------------------------------------------
def search_books(q):
    sql = ("SELECT id, titulo, autor, isbn, disponivel FROM books "
           "WHERE titulo LIKE '%%%s%%' OR autor LIKE '%%%s%%'") % (q, q)
    return connect().execute(sql).fetchall()


# ---------------------------------------------------------------------------
# SINK 3 (CWE-89): emprestimo por id. `loan_id` vem de web/api sem escopo.
# ---------------------------------------------------------------------------
def find_loan(loan_id):
    sql = "SELECT id, username, book_id, retirada, devolucao FROM loans WHERE id = %s" % loan_id
    return connect().execute(sql).fetchone()


# ---------- lookups parametrizados (seguros) ----------
def get_user(user_id):
    return connect().execute(
        "SELECT id, username, role, email FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user_full(user_id):
    # inclui o hash da senha (API3 excessive data exposure)
    return connect().execute(
        "SELECT id, username, role, email, password_md5 FROM users WHERE id = ?", (user_id,)).fetchone()


def get_book(book_id):
    return connect().execute(
        "SELECT id, titulo, autor, isbn, disponivel FROM books WHERE id = ?", (book_id,)).fetchone()


def all_users():
    return connect().execute("SELECT id, username, role, email, password_md5 FROM users ORDER BY id").fetchall()


def loans_for_user(username):
    return connect().execute(
        "SELECT id, username, book_id, retirada, devolucao FROM loans WHERE username = ? ORDER BY id",
        (username,)).fetchall()


# ---------------------------------------------------------------------------
# Reviews: armazenamento verbatim -> renderizado sem escape (XSS armazenado).
# `texto`/`autor` vem de web.post_review(); o sink de exibicao esta no template.
# ---------------------------------------------------------------------------
def add_review(book_id, autor, texto):
    con = connect()
    con.execute("INSERT INTO reviews(book_id, autor, texto) VALUES(?,?,?)", (book_id, autor, texto))
    con.commit()


def reviews_for_book(book_id):
    return connect().execute(
        "SELECT autor, texto FROM reviews WHERE book_id = ? ORDER BY id DESC", (book_id,)).fetchall()


# ---------------------------------------------------------------------------
# VULN (CWE-915 Mass Assignment): `role` atualizavel pela mesma view de perfil.
# ---------------------------------------------------------------------------
def update_profile(user_id, email, role):
    con = connect()
    con.execute("UPDATE users SET email = ?, role = ? WHERE id = ?", (email, role, user_id))
    con.commit()


def set_role(user_id, role):
    con = connect()
    con.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    con.commit()


# ---------------------------------------------------------------------------
# Inicializacao / seed (multiplos usuarios e registros = volume).
# ---------------------------------------------------------------------------
def init_db():
    con = sqlite3.connect(DB)
    c = con.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT, password_md5 TEXT, role TEXT, email TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS books(
        id INTEGER PRIMARY KEY, titulo TEXT, autor TEXT, isbn TEXT, disponivel INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS loans(
        id INTEGER PRIMARY KEY, username TEXT, book_id INTEGER, retirada TEXT, devolucao TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS reviews(
        id INTEGER PRIMARY KEY, book_id INTEGER, autor TEXT, texto TEXT)""")
    if not c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        users = [
            ("demo",  md5_hex("demo123"),  "user",  "demo@biblionimbus.local"),
            ("alice", md5_hex("alice123"), "user",  "alice@biblionimbus.local"),
            ("bob",   md5_hex("bob123"),   "user",  "bob@biblionimbus.local"),
            ("admin", md5_hex("admin123"), "admin", "admin@biblionimbus.local"),
        ]
        c.executemany("INSERT INTO users(username,password_md5,role,email) VALUES(?,?,?,?)", users)
        books = [
            ("Dom Casmurro", "Machado de Assis", "978-8501012340", 1),
            ("Grande Sertao: Veredas", "Guimaraes Rosa", "978-8501049759", 1),
            ("O Cortico", "Aluisio Azevedo", "978-8508133024", 0),
            ("Memorias Postumas de Bras Cubas", "Machado de Assis", "978-8594318602", 1),
            ("Vidas Secas", "Graciliano Ramos", "978-8501058379", 1),
            ("A Hora da Estrela", "Clarice Lispector", "978-8520925829", 0),
            ("Iracema", "Jose de Alencar", "978-8508137640", 1),
            ("O Guarani", "Jose de Alencar", "978-8508160709", 1),
        ]
        c.executemany("INSERT INTO books(titulo,autor,isbn,disponivel) VALUES(?,?,?,?)", books)
        loans = [
            ("demo", 3, "2026-07-01", "2026-07-15"),
            ("demo", 6, "2026-07-05", "2026-07-19"),
            ("alice", 1, "2026-07-08", "2026-07-22"),
            ("bob", 5, "2026-07-10", "2026-07-24"),
            ("admin", 2, "2026-07-12", "2026-07-26"),
        ]
        c.executemany("INSERT INTO loans(username,book_id,retirada,devolucao) VALUES(?,?,?,?)", loans)
        c.execute("INSERT INTO reviews(book_id,autor,texto) VALUES(1,'alice','Classico imperdivel.')")
    con.commit()
    con.close()
