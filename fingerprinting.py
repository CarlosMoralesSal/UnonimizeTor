#!/usr/bin/env python3
"""
fingerprinting.py – Análisis de cabeceras HTTP (como los generados por gowitness, zgrab, etc.)

Requisitos:
  pip install ujson pandas datasketch tqdm
"""

import hashlib
import pathlib
import sys
from typing import Union, List, Dict, Set

# dependencias básicas
try:
    import ujson as json
except ModuleNotFoundError:
    import json

import pandas as pd
from tqdm import tqdm

# datasketch opcional
try:
    from datasketch import MinHash, MinHashLSH
except ModuleNotFoundError:
    print("[!] 'datasketch' no está instalado — se omite near-duplicate MinHash")
    MinHash = MinHashLSH = None

# configuración
PATH: str = "resultados-array.json"
OUT_DIR = pathlib.Path(".")
VOLATILES: Set[str] = {"date", "etag", "last-modified", "content-length"}
SIM_THRESHOLD: float = 0.90
PERMUTATIONS: int = 128

# utilidades
def load_json_any(path: Union[str, pathlib.Path]) -> List[Dict]:
    path = pathlib.Path(path)
    try:
        with path.open("rb") as f:
            return json.load(f)
    except (json.JSONDecodeError, ValueError):
        data: List[Dict] = []
        with path.open("rb") as f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    data.append(json.loads(line))
                except (json.JSONDecodeError, ValueError) as e:
                    print(f"[!] Línea {n} ignorada: {e}", file=sys.stderr)
        return data

def canon_pairs(hdrs: List[Dict], ignore_vals: bool = False):
    if ignore_vals:
        return tuple(
            sorted(
                h["key"].lower()
                for h in hdrs
                if h["key"].lower() not in VOLATILES
            )
        )
    return tuple(
        sorted(
            (h["key"].lower(), h["value"].strip())
            for h in hdrs
            if h["key"].lower() not in VOLATILES
        )
    )

def make_fp_key(kv_tuple: tuple) -> str:
    """Crear un short fingerprint (hex) a partir de la tupla canonizada."""
    m = hashlib.sha1()
    for item in kv_tuple:
        if isinstance(item, tuple):
            m.update(item[0].encode() + b"\x00" + item[1].encode())
        else:
            m.update(item.encode())
    return m.hexdigest()[:12]

def normalize_server(srv: str) -> str:
    if not srv:
        return ""
    return srv.split("/")[0].lower().strip()

def extract_headers(record: Dict) -> List[Dict]:
    """
    Normaliza la representación de cabeceras esperada en los JSON de GoWitness/ZGrab.
    Se asume que 'record' contiene un campo tipo 'headers' con lista de {key, value}
    o un dict simple.
    """
    hdrs = []
    h = record.get("headers") or record.get("header") or record.get("response_headers")
    if isinstance(h, dict):
        for k, v in h.items():
            hdrs.append({"key": k, "value": str(v)})
    elif isinstance(h, list):
        for it in h:
            k = it.get("key") if isinstance(it, dict) else None
            v = it.get("value") if isinstance(it, dict) else None
            if k is not None:
                hdrs.append({"key": k, "value": "" if v is None else str(v)})
    return hdrs

def to_row(record: Dict, ignore_vals: bool = False) -> Dict:
    hdrs = extract_headers(record)
    key_fp = make_fp_key(canon_pairs(hdrs, ignore_vals=True))
    kv_fp = make_fp_key(canon_pairs(hdrs, ignore_vals=False))
    server = normalize_server(next((h["value"] for h in hdrs if h["key"].lower() == "server"), ""))
    num_headers = len([h for h in hdrs if h["key"].lower() not in VOLATILES])
    headers_set = set(h["key"].lower() for h in hdrs if h["key"].lower() not in VOLATILES)
    kv_pairs = tuple(sorted((h["key"].lower(), h["value"].strip()) for h in hdrs if h["key"].lower() not in VOLATILES))
    return {
        "url": record.get("final_url") or record.get("url") or record.get("input"),
        "key_fp": key_fp,
        "kv_fp": kv_fp,
        "server": server,
        "num_headers": num_headers,
        "headers_set": headers_set,
        "kv_pairs": kv_pairs,
        "raw": record
    }

def group_identical(rows: List[Dict]) -> Dict[str, List[Dict]]:
    by_kv = {}
    for r in rows:
        by_kv.setdefault(r["kv_fp"], []).append(r)
    return {k: v for k, v in by_kv.items() if len(v) > 1}

def export_identical(groups: Dict[str, List[Dict]], out_path: pathlib.Path):
    lines = []
    for k, items in groups.items():
        for it in items:
            lines.append(json.dumps({
                "url": it["url"],
                "key_fp": it["key_fp"],
                "kv_fp": it["kv_fp"],
                "server": it["server"],
                "num_headers": it["num_headers"],
                "headers_set": list(it["headers_set"]),
                "kv_pairs": list(it["kv_pairs"])
            }, ensure_ascii=False))
    out_path.write_text("\n".join(lines), encoding="utf-8")

def compute_top_servers(rows: List[Dict], out_csv: pathlib.Path):
    df = pd.DataFrame([{"server": r["server"]} for r in rows])
    top = df["server"].value_counts().reset_index()
    top.columns = ["server", "count"]
    top.to_csv(out_csv, index=False)

def minhash_near_duplicates(rows: List[Dict], threshold: float = SIM_THRESHOLD, perms: int = PERMUTATIONS):
    if MinHash is None:
        print("[!] datasketch no disponible — se omite MinHash LSH")
        return {}
    lsh = MinHashLSH(threshold=threshold, num_perm=perms)
    mhashes = {}
    for i, r in enumerate(rows):
        m = MinHash(num_perm=perms)
        for k in r["headers_set"]:
            m.update(k.encode())
        lsh.insert(str(i), m)
        mhashes[str(i)] = m
    groups = {}
    for i in mhashes:
        res = lsh.query(mhashes[i])
        if len(res) > 1:
            groups.setdefault(tuple(sorted(res)), []).append(int(i))
    return groups

def main():
    data = load_json_any(PATH)
    if not data:
        print("[!] No hay datos en", PATH)
        return 1

    # Filtrar respuestas con codigo 200 (si aplica)
    ok = [o for o in data if (o.get("response_code") == 200) or (o.get("status") == 200) or (o.get("response_code") is None)]
    rows = []
    for rec in tqdm(ok, desc="Procesando headers"):
        try:
            rows.append(to_row(rec))
        except Exception as e:
            print(f"[!] Error procesando registro: {e}", file=sys.stderr)

    # Agrupar idénticos (kv_fp)
    identical = group_identical(rows)
    export_identical(identical, OUT_DIR / "identical_fingerprints.csv")

    # Estadísticas servidores
    compute_top_servers(rows, OUT_DIR / "top_server.csv")

    # Near-duplicates con MinHash (opcional)
    if MinHash is not None:
        groups = minhash_near_duplicates(rows)
        # Guardar near duplicates simples
        with (OUT_DIR / "near_duplicates.txt").open("w", encoding="utf-8") as fh:
            for k, v in groups.items():
                fh.write(f"{k}\n")

    print(f"[+] Procesados {len(rows)} registros. Identical groups: {len(identical)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
