BEGIN;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='presentation') THEN
    IF to_regclass('presentation._fixture_meta') IS NULL THEN
      RAISE EXCEPTION 'Refusing to use an existing non-fixture presentation schema';
    END IF;
    IF obj_description('presentation._fixture_meta'::regclass,'pg_class') IS DISTINCT FROM 'zt-terminal-fixture-v1' THEN
      RAISE EXCEPTION 'Fixture ownership marker did not match; nothing reset';
    END IF;
  ELSE
    CREATE SCHEMA presentation;
    CREATE TABLE presentation._fixture_meta(version integer NOT NULL);
    COMMENT ON TABLE presentation._fixture_meta IS 'zt-terminal-fixture-v1';
    INSERT INTO presentation._fixture_meta VALUES(1);
  END IF;
END $$;
CREATE TABLE IF NOT EXISTS presentation.customers(id serial PRIMARY KEY,full_name text NOT NULL,city text NOT NULL,national_id text NOT NULL);
CREATE TABLE IF NOT EXISTS presentation.orders(id serial PRIMARY KEY,customer_id integer NOT NULL REFERENCES presentation.customers(id),product text NOT NULL,amount_mad numeric(10,2) NOT NULL);
TRUNCATE presentation.orders,presentation.customers RESTART IDENTITY;
INSERT INTO presentation.customers(full_name,city,national_id) VALUES('Demo Amina','Fes','FAKE-001'),('Demo Youssef','Casablanca','FAKE-002');
INSERT INTO presentation.orders(customer_id,product,amount_mad) VALUES(1,'Demo headset',499),(2,'Demo keyboard',149);
REVOKE ALL ON SCHEMA presentation FROM PUBLIC;
GRANT USAGE ON SCHEMA presentation TO analyst_ro,app_rw,dba_admin;
GRANT SELECT(id,full_name,city) ON presentation.customers TO analyst_ro;
GRANT SELECT ON presentation.orders TO analyst_ro;
GRANT SELECT,INSERT,UPDATE ON presentation.customers,presentation.orders TO app_rw;
GRANT USAGE,SELECT ON SEQUENCE presentation.customers_id_seq,presentation.orders_id_seq TO app_rw;
GRANT ALL ON presentation.customers,presentation.orders TO dba_admin;
GRANT ALL ON SEQUENCE presentation.customers_id_seq,presentation.orders_id_seq TO dba_admin;
COMMIT;
