-- Base de la tienda demo. Se ejecuta una vez, al crear el contenedor de Postgres.
-- app_blue arranca activo con una contraseña CONOCIDA: es la clave que "se filtra" en la demo.
-- app_green arranca sin login: Rotar lo activa con una contraseña nueva al rotar.

CREATE TABLE productos (
  id      SERIAL PRIMARY KEY,
  nombre  TEXT NOT NULL,
  precio  INTEGER NOT NULL
);

INSERT INTO productos (nombre, precio) VALUES
  ('Polera Hack Infra', 12990),
  ('Taza Velum', 6990),
  ('Stickers indies.cl', 1990);

CREATE ROLE app_blue  LOGIN   PASSWORD 'clave_filtrada_demo_123';
CREATE ROLE app_green NOLOGIN PASSWORD NULL;

GRANT CONNECT ON DATABASE tienda TO app_blue, app_green;
GRANT USAGE ON SCHEMA public TO app_blue, app_green;
GRANT SELECT, INSERT, UPDATE, DELETE ON productos TO app_blue, app_green;
GRANT USAGE, SELECT ON SEQUENCE productos_id_seq TO app_blue, app_green;
