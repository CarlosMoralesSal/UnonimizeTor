#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lee un listado de dominios .onion desde TXT o Excel, verifica a través de Tor
cuáles responden con HTTP 200 y:
  1) Guarda **todas las columnas originales del Excel** en una tabla `input_excel`.
  2) Guarda los **servicios activos (HTTP 200)** en `onions_200` con metadatos (título, tiempo, server...).

Requisitos:
  - Tor en marcha con SOCKS5 en 127.0.0.1:9050 (por defecto)
  - pip install requests[socks] pandas openpyxl

Uso:
  # Desde Excel (indicando la columna que contiene el .onion)
  python onion_checker.py --excel dominios.xlsx --col "Hidden Service" --db onions.db

  # Desde TXT (uno por línea)
  python onion_checker.py --in dominios.txt --db onions.db

Notas:
  - `input_excel` almacenará las filas del Excel con **todas** sus columnas + columna `__host` normalizada.
  - Si ejecutas el script varias veces, hace *upsert* por `__host` y actualiza datos.
"""

import argparse
import re
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Optional, Tuple, List, Dict

import requests
import pandas as pd

UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

ONION_RE = re.compile(
    r"^(?:(?:https?://)?)(?P<host>(?:[a-z2-7]{56}|[a-z2-7]{16}))\.onion(?P<path>/.*)?$",
    re.IGNORECASE,
)

MAX_BYTES_TO_READ = 200_000

DDL_ONIONS_200 = """
CREATE TABLE IF NOT EXISTS onions_200 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    title TEXT,
    content_length INTEGER,
    response_ms INTEGER NOT NULL,
    server_header TEXT,
    checked_at TEXT NOT NULL,
    UNIQUE(host)
);
"""

DDL_INPUT_BASE = """
CREATE TABLE IF NOT EXISTS input_excel (
    __host TEXT PRIMARY KEY
);
"""


def init_db(db_path: str) -> sqlite3.Connection:
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL;")
    con.execute("PRAGMA synchronous=NORMAL;")
    con.execute(DDL_ONIONS_200)
    con.execute(DDL_INPUT_BASE)
    return con


# ------------------------- utilidades columnas dinámicas ------------------ #

def sanitize_col(name: str) -> str:
    name = str(name).strip()
    # snake_case muy permisivo
    name = re.sub(r"[^0-9a-zA-Z_]+", "_", name)
    name = re.sub(r"_+", "_", name).strip("_")
    if not name:
        name = "col"
    if name[0].isdigit():
        name = "c_" + name
    # evitar colisiones con __host
    if name.lower() == "__host":
        name = "_host"
    return name


def ensure_columns(con: sqlite3.Connection, table: str, cols: List[str]) -> None:
    cur = con.execute(f"PRAGMA table_info({table});")
    existing = {row[1] for row in cur.fetchall()}  # name is at index 1
    for c in cols:
        if c not in existing:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {c} TEXT;")


def upsert_input_row(con: sqlite3.Connection, table: str, row: Dict[str, str]) -> None:
    cols = list(row.keys())
    placeholders = ", ".join([f":{c}" for c in cols])
    col_list = ", ".join(cols)
    # UPSERT por __host (PRIMARY KEY)
    set_list = ", ".join([f"{c}=excluded.{c}" for c in cols if c != "__host"]) \
        or "__host=excluded.__host"
    sql = f"""
        INSERT INTO {table} ({col_list}) VALUES ({placeholders})
        ON CONFLICT(__host) DO UPDATE SET {set_list};
    """
    con.execute(sql, row)


# ------------------------- HTTP vía Tor ----------------------------------- #

class TorClient:
    def __init__(self, socks: str, timeout: int):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": UA})
        self.session.proxies.update({
            "http": f"socks5h://{socks}",
            "https": f"socks5h://{socks}",
        })
        self.timeout = timeout

    def get200(self, url: str) -> Tuple[int, Optional[requests.Response]]:
        try:
            with self.session.get(url, timeout=self.timeout, stream=True, allow_redirects=True) as r:
                status = r.status_code
                if status == 200:
                    total = 0
                    for chunk in r.iter_content(chunk_size=8192):
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_BYTES_TO_READ:
                            break
                    return status, r
                else:
                    return status, r
        except Exception:
            return 0, None

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

def extract_title(text_bytes: bytes) -> Optional[str]:
    try:
        text = text_bytes.decode('utf-8', errors='replace')
    except Exception:
        return None
    m = TITLE_RE.search(text)
    if not m:
        return None
    title = m.group(1)
    title = re.sub(r"\s+", " ", title).strip()
    return title[:500] if title else None


# ------------------------- parsing / normalización ------------------------ #

def normalize_line(line: str) -> Optional[str]:
    line = str(line).strip()
    if not line or line.startswith('#'):
        return None
    if not line.lower().startswith(('http://', 'https://')):
        line = 'http://' + line
    m = ONION_RE.match(line)
    if not m:
        return None
    host = m.group('host').lower()
    path = m.group('path') or '/'
    return f"http://{host}.onion{path}"


def host_from_url(url: str) -> str:
    m = re.match(r'^https?://([^/]+)/', url)
    return (m.group(1).lower() if m else url.lower())


# ------------------------- carga fuentes ---------------------------------- #

def load_from_excel(con: sqlite3.Connection, xlsx_path: str, col: str) -> List[str]:
    df = pd.read_excel(xlsx_path)
    if col not in df.columns:
        raise ValueError(f"No se encuentra la columna '{col}' en el Excel")

    # Preparar tabla input_excel con columnas dinámicas
    sanitized_cols = {c: sanitize_col(c) for c in df.columns}
    ensure_columns(con, "input_excel", list(sanitized_cols.values()))

    urls: List[str] = []
    for _, r in df.iterrows():
        onion_raw = r[col]
        if pd.isna(onion_raw):
            continue
        norm = normalize_line(str(onion_raw))
        if not norm:
            continue
        host = host_from_url(norm)
        # Construir dict de inserción
        row_dict = {sanitized_cols[k]: ("" if pd.isna(v) else str(v)) for k, v in r.items()}
        row_dict["__host"] = host
        upsert_input_row(con, "input_excel", row_dict)
        urls.append(norm)
    con.commit()
    return urls


def load_from_txt(path: str, con: sqlite3.Connection) -> List[str]:
    with open(path, 'r', encoding='utf-8') as f:
        raw_lines = [ln for ln in f]
    urls: List[str] = []
    for ln in raw_lines:
        norm = normalize_line(ln)
        if norm:
            host = host_from_url(norm)
            # asegurar fila mínima en input_excel aunque venga de TXT
            upsert_input_row(con, "input_excel", {"__host": host})
            urls.append(norm)
    con.commit()
    return urls


# ------------------------- inserción resultados --------------------------- #

def upsert_ok(con: sqlite3.Connection, row: Dict[str, object]) -> None:
    con.execute(
        """
        INSERT INTO onions_200 (host, url, status_code, title, content_length, response_ms, server_header, checked_at)
        VALUES (:host, :url, :status_code, :title, :content_length, :response_ms, :server_header, :checked_at)
        ON CONFLICT(host) DO UPDATE SET
            url=excluded.url,
            status_code=excluded.status_code,
            title=COALESCE(excluded.title, onions_200.title),
            content_length=excluded.content_length,
            response_ms=excluded.response_ms,
            server_header=excluded.server_header,
            checked_at=excluded.checked_at;
        """,
        row,
    )


# ------------------------- worker / main ---------------------------------- #

def probe_one(client: TorClient, url: str) -> Optional[Dict[str, object]]:
    t0 = time.perf_counter_ns()
    status, resp = client.get200(url)
    t1 = time.perf_counter_ns()
    ms = int((t1 - t0) / 1_000_000)

    if status != 200 or resp is None:
        return None

    server = resp.headers.get('Server')
    clen = resp.headers.get('Content-Length')
    try:
        clen_i = int(clen) if clen is not None else None
    except Exception:
        clen_i = None

    title = None
    try:
        r2 = client.session.get(url, timeout=client.timeout, headers={'Range': 'bytes=0-200000'}, allow_redirects=True)
        if r2.status_code in (200, 206):
            content = r2.content[:MAX_BYTES_TO_READ]
            title = extract_title(content)
    except Exception:
        pass

    return {
        'url': url,
        'host': host_from_url(url),
        'status_code': status,
        'title': title,
        'content_length': clen_i,
        'response_ms': ms,
        'server_header': server,
        'checked_at': datetime.now(timezone.utc).isoformat()
    }


def run(args):
    con = init_db(args.db)
    client = TorClient(args.socks, args.timeout)

    # Cargar fuentes
    urls: List[str] = []
    if args.excel:
        urls.extend(load_from_excel(con, args.excel, args.col))
    if args.infile:
        urls.extend(load_from_txt(args.infile, con))

    # dedup conservando orden
    seen = set()
    urls_unique: List[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            urls_unique.append(u)

    if not urls_unique:
        print("[!] No hay entradas válidas .onion.")
        return 1

    print(f"[*] Objetivos válidos: {len(urls_unique)}")

    ok = 0
    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        future_map = {ex.submit(probe_one, client, u): u for u in urls_unique}
        for fut in as_completed(future_map):
            res = fut.result()
            if res is None:
                continue
            try:
                upsert_ok(con, res)
                con.commit()
                ok += 1
                print(f"[200] {res['host']} ({res['response_ms']} ms) -> guardado")
            except Exception as e:
                print(f"[!] Error DB: {e}")

    print(f"[*] Hecho. {ok} servicios con HTTP 200 almacenados en {args.db}")
    return 0


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Checker .onion HTTP 200 -> SQLite (TXT o Excel, guarda todas las columnas del Excel)")
    p.add_argument("--in", dest="infile", help="Fichero TXT con dominios/URLs .onion")
    p.add_argument("--excel", dest="excel", help="Fichero Excel con dominios/URLs .onion")
    p.add_argument("--col", dest="col", default="Hidden Service", help="Columna del Excel con el dominio .onion")
    p.add_argument("--db", dest="db", default="onions.db", help="Ruta a la base de datos SQLite")
    p.add_argument("--socks", dest="socks", default="127.0.0.1:9050", help="SOCKS5 de Tor, host:puerto")
    p.add_argument("--timeout", dest="timeout", type=int, default=20, help="Timeout por petición (s)")
    p.add_argument("--concurrency", dest="concurrency", type=int, default=20, help="Hilos concurrentes")
    return p.parse_args(argv)


if __name__ == "__main__":
    sys.exit(run(parse_args()))
