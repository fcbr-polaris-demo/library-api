import os
import sqlite3

from flask import request


def export_loans():
    """Exports the loans of a reader."""
    reader = request.args.get("reader", "")
    conn = sqlite3.connect("library.db")
    rows = conn.execute(f"SELECT * FROM loans WHERE reader = '{reader}'").fetchall()
    os.system("zip /tmp/export.zip /data/" + reader)
    return f"<h1>Loans of {reader}</h1>{rows}"