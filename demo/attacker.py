"""El atacante de la demo. Dueño: Diego.

Intenta entrar a Postgres con la clave filtrada cada segundo y lo muestra en grande.
  python demo/attacker.py
"""
import time
from datetime import datetime

import psycopg

LEAKED = dict(host="localhost", port=5432, dbname="tienda", user="app_blue",
              password="clave_filtrada_demo_123", connect_timeout=2)

first_denied = None
start = time.time()
while True:
    try:
        with psycopg.connect(**LEAKED) as c:
            c.execute("SELECT count(*) FROM productos")
        print(f"\033[92m{datetime.now():%H:%M:%S}  ✔  ACCESO con la clave filtrada\033[0m")
    except psycopg.Error:
        if first_denied is None:
            first_denied = time.time()
        print(f"\033[91m{datetime.now():%H:%M:%S}  ✘  ACCESO DENEGADO  "
              f"(clave muerta hace {time.time() - first_denied:.0f} s)\033[0m")
    time.sleep(1)
