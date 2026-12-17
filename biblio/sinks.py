# -*- coding: utf-8 -*-
"""
Sinks adicionais (propositalmente vulneraveis) — BiblioNimbus.
As fontes (request.*) chegam pelo blueprint web.py -> fluxos cross-file (SAST).
Imports pesados/opcionais sao lazy para nao quebrar o boot se ausentes.
"""
import random
import re


# VULN (CWE-95 Code Injection): eval de expressao do cliente.
def do_eval(expr):
    return eval(expr)


# VULN (CWE-95 Code Injection): exec de codigo do cliente.
def do_exec(code):
    ns = {}
    exec(code, ns)  # noqa: S102
    return ns


# VULN (CWE-330/338 Insecure Randomness): token previsivel (random nao-cripto).
def weak_token():
    return "".join(random.choice("0123456789abcdef") for _ in range(16))


# VULN (CWE-1333 ReDoS): regex controlada pelo cliente.
def regex_match(pattern, subject):
    return re.search(pattern, subject) is not None


# VULN (CWE-611 XXE): lxml com resolucao de entidades externas habilitada.
def parse_xml(data):
    from lxml import etree  # lazy
    parser = etree.XMLParser(resolve_entities=True, no_network=False, load_dtd=True)
    root = etree.fromstring(data.encode("utf-8"), parser)
    return etree.tostring(root, encoding="unicode")


# VULN (CWE-22 Path Traversal): extracao de tar sem validar caminhos (tar slip).
def extract_tar(path, dest):
    import tarfile  # lazy
    with tarfile.open(path) as tf:
        tf.extractall(dest)  # membros com ../ escapam 'dest'
    return dest


# VULN (CWE-327 Weak Crypto): "cifra" com DES via hashlib/xor estatico.
def weak_cipher(data):
    import hashlib
    key = hashlib.md5(b"biblio-static-key").digest()  # chave derivada de segredo fixo
    out = bytes(b ^ key[i % len(key)] for i, b in enumerate(data.encode("utf-8")))
    return out.hex()
