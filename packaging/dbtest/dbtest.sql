-- DBTEST, the sample database of UgaritDB. All people, companies and numbers in it are made up.
-- `ugarit-admin create-dbtest` runs this file on a new database. Every line is one statement, with a semicolon at its end.
-- The same version always gives the same rows, so tests and examples can rely on them.

CREATE SCHEMA hr;
CREATE SCHEMA sales;

CREATE ROW TABLE hr.departments (id BIGINT PRIMARY KEY, name TEXT NOT NULL, city TEXT NOT NULL);
INSERT INTO hr.departments VALUES (1, 'Management', 'Berlin'), (2, 'Sales', 'Hamburg'), (3, 'Purchasing', 'Hamburg'), (4, 'Warehouse', 'Leipzig'), (5, 'Accounting', 'Berlin'), (6, 'IT', 'München'), (7, 'Support', 'Köln');

CREATE ROW TABLE hr.employees (id BIGINT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, department_id BIGINT NOT NULL REFERENCES hr.departments(id) ON DELETE RESTRICT, manager_id BIGINT, hired DATE NOT NULL, salary DECIMAL(10,2) NOT NULL CHECK (salary > '0.00'), active BOOLEAN NOT NULL);
INSERT INTO hr.employees WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60) SELECT i, concat(CASE mod(i, 10) WHEN 0 THEN 'Layla' WHEN 1 THEN 'Anna' WHEN 2 THEN 'Omar' WHEN 3 THEN 'Jürgen' WHEN 4 THEN 'Sara' WHEN 5 THEN 'Paul' WHEN 6 THEN 'Zoë' WHEN 7 THEN 'Yusuf' WHEN 8 THEN 'Marta' ELSE 'Karim' END, ' ', CASE mod(floor(i / 10), 6) WHEN 0 THEN 'Haddad' WHEN 1 THEN 'Schmidt' WHEN 2 THEN 'Khoury' WHEN 3 THEN 'Rossi' WHEN 4 THEN 'Müller' ELSE 'Novak' END), concat('employee', i, '@dbtest.example'), CASE WHEN i <= 3 THEN 1 ELSE 2 + mod(i, 6) END, CASE WHEN i = 1 THEN NULL WHEN i <= 9 THEN 1 ELSE 4 + mod(i, 6) END, concat(2015 + mod(i, 11), '-', lpad(1 + mod(i * 5, 12), 2, '0'), '-', lpad(1 + mod(i * 7, 28), 2, '0')), concat(CASE WHEN i = 1 THEN 9800 WHEN i <= 9 THEN 6000 + i * 100 ELSE 2800 + mod(i * 137, 2400) END, '.00'), mod(i, 15) <> 0 FROM n;
CREATE UNIQUE INDEX employees_email ON hr.employees (email);
CREATE INDEX employees_department ON hr.employees (department_id);

CREATE ROW TABLE sales.customers (id BIGINT PRIMARY KEY, name TEXT NOT NULL, email TEXT, country TEXT NOT NULL, city TEXT NOT NULL, created_at TIMESTAMP NOT NULL);
INSERT INTO sales.customers WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200) SELECT i, concat(CASE mod(i, 19) WHEN 0 THEN 'Cedar' WHEN 1 THEN 'Blue Harbor' WHEN 2 THEN 'Nordlicht' WHEN 3 THEN 'Ras Shamra' WHEN 4 THEN 'Café Étoile' WHEN 5 THEN 'Golden Olive' WHEN 6 THEN 'Straßen & Söhne' WHEN 7 THEN 'شركة النور' WHEN 8 THEN 'Silver Lake' WHEN 9 THEN 'O''Neil' WHEN 10 THEN 'Atlas' WHEN 11 THEN 'Phoenix' WHEN 12 THEN '明月商店' WHEN 13 THEN 'कमल भंडार' WHEN 14 THEN 'Compañía Peña' WHEN 15 THEN 'পদ্মা ট্রেডার্স' WHEN 16 THEN 'Irmãos Conceição' WHEN 17 THEN 'Toko Melati' ELSE 'گلستان کتب خانہ' END, ' ', i), CASE WHEN mod(i, 25) = 0 THEN NULL ELSE concat('customer', i, '@dbtest.example') END, CASE mod(i, 7) WHEN 0 THEN 'Germany' WHEN 1 THEN 'Syria' WHEN 2 THEN 'France' WHEN 3 THEN 'Italy' WHEN 4 THEN 'Germany' WHEN 5 THEN 'Lebanon' ELSE 'Spain' END, CASE mod(i, 7) WHEN 0 THEN 'Berlin' WHEN 1 THEN 'Latakia' WHEN 2 THEN 'Lyon' WHEN 3 THEN 'Milano' WHEN 4 THEN 'Hamburg' WHEN 5 THEN 'Beirut' ELSE 'Madrid' END, concat(2020 + mod(i, 6), '-', lpad(1 + mod(i, 12), 2, '0'), '-', lpad(1 + mod(i * 3, 28), 2, '0'), ' ', lpad(mod(i, 24), 2, '0'), ':', lpad(mod(i * 7, 60), 2, '0'), ':00') FROM n;
CREATE INDEX customers_country ON sales.customers (country, city);

CREATE ROW TABLE sales.products (id BIGINT PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, price DECIMAL(10,2) NOT NULL CHECK (price > '0.00'), weight_kg DOUBLE, details TEXT, stock BIGINT NOT NULL DEFAULT 0);
INSERT INTO sales.products WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 120) SELECT i, concat(CASE mod(i, 4) WHEN 0 THEN 'Classic ' WHEN 1 THEN 'Compact ' WHEN 2 THEN 'Large ' ELSE 'Travel ' END, CASE mod(i, 5) WHEN 0 THEN 'Lamp' WHEN 1 THEN 'Desk' WHEN 2 THEN 'Keyboard' WHEN 3 THEN 'Notebook' ELSE 'Kettle' END, ' ', i), CASE mod(i, 5) WHEN 0 THEN 'Home' WHEN 1 THEN 'Furniture' WHEN 2 THEN 'Electronics' WHEN 3 THEN 'Office' ELSE 'Kitchen' END, concat(5 + mod(i * 37, 400), '.', lpad(mod(i * 25, 100), 2, '0')), CASE WHEN mod(i, 20) = 0 THEN NULL ELSE 0.25 * (1 + mod(i, 30)) END, concat('{"color":"', CASE mod(i, 3) WHEN 0 THEN 'black' WHEN 1 THEN 'white' ELSE 'green' END, '","warranty_years":', 1 + mod(i, 3), ',"tags":["dbtest","p', i, '"]}'), mod(i * 53, 250) FROM n;

-- The ten languages with the most speakers, in this order, and the names of the products in each of them
CREATE ROW TABLE sales.languages (code TEXT PRIMARY KEY, place BIGINT NOT NULL, name TEXT NOT NULL, own_name TEXT NOT NULL);
INSERT INTO sales.languages VALUES ('en', 1, 'English', 'English'), ('zh', 2, 'Mandarin Chinese', '中文'), ('hi', 3, 'Hindi', 'हिन्दी'), ('es', 4, 'Spanish', 'Español'), ('ar', 5, 'Arabic', 'العربية'), ('fr', 6, 'French', 'Français'), ('bn', 7, 'Bengali', 'বাংলা'), ('pt', 8, 'Portuguese', 'Português'), ('id', 9, 'Indonesian', 'Bahasa Indonesia'), ('ur', 10, 'Urdu', 'اردو');
CREATE UNIQUE INDEX languages_place ON sales.languages (place);
CREATE ROW TABLE sales.product_names (product_id BIGINT NOT NULL REFERENCES sales.products(id) ON DELETE CASCADE, language TEXT NOT NULL REFERENCES sales.languages(code) ON DELETE RESTRICT, name TEXT NOT NULL, PRIMARY KEY (product_id, language));
INSERT INTO sales.product_names SELECT p.id, w.language, concat(w.name, ' ', p.id) FROM sales.products p JOIN (SELECT 0 AS kind, 'en' AS language, 'Lamp' AS name UNION ALL SELECT 1, 'en', 'Desk' UNION ALL SELECT 2, 'en', 'Keyboard' UNION ALL SELECT 3, 'en', 'Notebook' UNION ALL SELECT 4, 'en', 'Kettle' UNION ALL SELECT 0, 'zh', '台灯' UNION ALL SELECT 1, 'zh', '书桌' UNION ALL SELECT 2, 'zh', '键盘' UNION ALL SELECT 3, 'zh', '笔记本' UNION ALL SELECT 4, 'zh', '水壶' UNION ALL SELECT 0, 'hi', 'लैंप' UNION ALL SELECT 1, 'hi', 'मेज़' UNION ALL SELECT 2, 'hi', 'कीबोर्ड' UNION ALL SELECT 3, 'hi', 'नोटबुक' UNION ALL SELECT 4, 'hi', 'केतली' UNION ALL SELECT 0, 'es', 'Lámpara' UNION ALL SELECT 1, 'es', 'Escritorio' UNION ALL SELECT 2, 'es', 'Teclado' UNION ALL SELECT 3, 'es', 'Cuaderno' UNION ALL SELECT 4, 'es', 'Hervidor' UNION ALL SELECT 0, 'ar', 'مصباح' UNION ALL SELECT 1, 'ar', 'مكتب' UNION ALL SELECT 2, 'ar', 'لوحة مفاتيح' UNION ALL SELECT 3, 'ar', 'دفتر' UNION ALL SELECT 4, 'ar', 'غلاية' UNION ALL SELECT 0, 'fr', 'Lampe' UNION ALL SELECT 1, 'fr', 'Bureau' UNION ALL SELECT 2, 'fr', 'Clavier' UNION ALL SELECT 3, 'fr', 'Cahier' UNION ALL SELECT 4, 'fr', 'Bouilloire' UNION ALL SELECT 0, 'bn', 'বাতি' UNION ALL SELECT 1, 'bn', 'ডেস্ক' UNION ALL SELECT 2, 'bn', 'কিবোর্ড' UNION ALL SELECT 3, 'bn', 'খাতা' UNION ALL SELECT 4, 'bn', 'কেটলি' UNION ALL SELECT 0, 'pt', 'Luminária' UNION ALL SELECT 1, 'pt', 'Escrivaninha' UNION ALL SELECT 2, 'pt', 'Teclado' UNION ALL SELECT 3, 'pt', 'Caderno' UNION ALL SELECT 4, 'pt', 'Chaleira' UNION ALL SELECT 0, 'id', 'Lampu' UNION ALL SELECT 1, 'id', 'Meja tulis' UNION ALL SELECT 2, 'id', 'Papan ketik' UNION ALL SELECT 3, 'id', 'Buku catatan' UNION ALL SELECT 4, 'id', 'Ketel' UNION ALL SELECT 0, 'ur', 'لیمپ' UNION ALL SELECT 1, 'ur', 'میز' UNION ALL SELECT 2, 'ur', 'کی بورڈ' UNION ALL SELECT 3, 'ur', 'نوٹ بک' UNION ALL SELECT 4, 'ur', 'کیتلی') w ON w.kind = mod(p.id, 5);

CREATE ROW TABLE sales.orders (id BIGINT PRIMARY KEY, customer_id BIGINT NOT NULL REFERENCES sales.customers(id) ON DELETE RESTRICT, employee_id BIGINT NOT NULL REFERENCES hr.employees(id) ON DELETE RESTRICT, ordered DATE NOT NULL, status TEXT NOT NULL CHECK (status IN ('new', 'paid', 'shipped', 'cancelled')));
INSERT INTO sales.orders WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) SELECT i, 1 + mod(i * 7919, 190), 10 + mod(i * 31, 51), concat(2024 + floor((i - 1) / 500), '-', lpad(1 + floor(mod(i - 1, 500) * 12 / 500), 2, '0'), '-', lpad(1 + mod(i, 28), 2, '0')), CASE WHEN mod(i, 20) = 0 THEN 'cancelled' WHEN i > 980 THEN 'new' WHEN i > 940 THEN 'paid' ELSE 'shipped' END FROM n;

CREATE COLUMN TABLE sales.order_items (order_id BIGINT NOT NULL REFERENCES sales.orders(id) ON DELETE CASCADE, line BIGINT NOT NULL, product_id BIGINT NOT NULL REFERENCES sales.products(id) ON DELETE RESTRICT, quantity BIGINT NOT NULL CHECK (quantity > 0), unit_price DECIMAL(10,2) NOT NULL, PRIMARY KEY (order_id, line));
INSERT INTO sales.order_items SELECT x.order_id, x.line, x.product_id, x.quantity, p.price FROM (SELECT o.id AS order_id, l.line AS line, 1 + mod(o.id * 13 + l.line * 29, 120) AS product_id, 1 + mod(o.id + l.line, 5) AS quantity FROM sales.orders o CROSS JOIN (SELECT 1 AS line UNION ALL SELECT 2 UNION ALL SELECT 3) l WHERE l.line <= 1 + mod(o.id, 3)) x JOIN sales.products p ON p.id = x.product_id;

-- Places on the earth, as longitude and latitude
CREATE ROW TABLE sales.stores (id BIGINT PRIMARY KEY, name TEXT NOT NULL, country TEXT NOT NULL, place GEOMETRY NOT NULL CHECK (ST_SRID(place) = 4326));
INSERT INTO sales.stores VALUES (1, 'Berlin', 'Germany', 'SRID=4326;POINT(13.405 52.52)'), (2, 'Hamburg', 'Germany', 'SRID=4326;POINT(9.9937 53.5511)'), (3, 'Latakia', 'Syria', 'SRID=4326;POINT(35.7797 35.5317)'), (4, 'Lyon', 'France', 'SRID=4326;POINT(4.8357 45.764)'), (5, 'Milano', 'Italy', 'SRID=4326;POINT(9.19 45.4642)'), (6, 'Beirut', 'Lebanon', 'SRID=4326;POINT(35.5018 33.8938)'), (7, 'Madrid', 'Spain', 'SRID=4326;POINT(-3.7038 40.4168)');
CREATE INDEX stores_place ON sales.stores USING SPATIAL (place);

-- Orders as the web shop sends them
CREATE ROW TABLE sales.web_orders (id BIGINT PRIMARY KEY, document JSON NOT NULL);
INSERT INTO sales.web_orders SELECT o.id, JSON_OBJECT('order', o.id, 'customer', JSON_OBJECT('id', o.customer_id, 'country', c.country), 'ordered', o.ordered, 'items', JSON_ARRAYAGG(JSON_OBJECT('product', i.product_id, 'quantity', i.quantity, 'price', i.unit_price) ORDER BY i.line)) FROM sales.orders o JOIN sales.customers c ON c.id = o.customer_id JOIN sales.order_items i ON i.order_id = o.id WHERE o.id > 800 GROUP BY o.id, o.customer_id, c.country, o.ordered;

CREATE VIEW sales.revenue AS SELECT substr(o.ordered, 1, 4) AS year, p.category, SUM(i.quantity * i.unit_price) AS revenue, STDDEV(i.quantity * i.unit_price) AS spread FROM sales.orders o JOIN sales.order_items i ON i.order_id = o.id JOIN sales.products p ON p.id = i.product_id GROUP BY ROLLUP (substr(o.ordered, 1, 4), p.category);
CREATE VIEW hr.staff AS SELECT e.id, e.name, d.name AS department, d.city, m.name AS manager, e.hired FROM hr.employees e JOIN hr.departments d ON d.id = e.department_id LEFT JOIN hr.employees m ON m.id = e.manager_id WHERE e.active = TRUE;
CREATE VIEW sales.order_totals AS SELECT o.id, o.customer_id, o.ordered, o.status, SUM(i.quantity * i.unit_price) AS total FROM sales.orders o JOIN sales.order_items i ON i.order_id = o.id GROUP BY o.id, o.customer_id, o.ordered, o.status;
CREATE MATERIALIZED VIEW sales.units_by_country AS SELECT c.country, COUNT(*) AS items, SUM(i.quantity) AS units FROM sales.order_items i JOIN sales.orders o ON o.id = i.order_id JOIN sales.customers c ON c.id = o.customer_id WHERE o.status <> 'cancelled' GROUP BY c.country;

CREATE SEQUENCE order_ids START WITH 1001;
CREATE ROW TABLE sales.stock_changes (product_id BIGINT NOT NULL, changed_at TIMESTAMP NOT NULL, old_stock BIGINT NOT NULL, new_stock BIGINT NOT NULL);
CREATE TRIGGER products_stock AFTER UPDATE ON sales.products FOR EACH ROW LANGUAGE UGARITSCRIPT AS BEGIN DECLARE v_now TEXT := current_timestamp(); IF NEW.stock <> OLD.stock THEN INSERT INTO sales.stock_changes VALUES (NEW.id, :v_now, OLD.stock, NEW.stock); END IF; END;
CREATE FUNCTION with_vat (IN net DOUBLE, IN percent DOUBLE) RETURNS DOUBLE LANGUAGE UGARITSCRIPT AS BEGIN RETURN net * (100 + percent) / 100; END;
CREATE PROCEDURE customers_in (IN p_country TEXT, OUT o_customers TABLE (id BIGINT, name TEXT, city TEXT)) LANGUAGE UGARITSCRIPT AS BEGIN o_customers = SELECT id, name, city FROM sales.customers WHERE country = :p_country; END;

CREATE ROLE dbtest_reader;
GRANT SELECT ON hr.departments TO dbtest_reader;
GRANT SELECT (id, name, department_id, manager_id, hired, active) ON hr.employees TO dbtest_reader;
GRANT SELECT ON sales.customers TO dbtest_reader;
GRANT SELECT ON sales.products TO dbtest_reader;
GRANT SELECT ON sales.languages TO dbtest_reader;
GRANT SELECT ON sales.product_names TO dbtest_reader;
GRANT SELECT ON sales.orders TO dbtest_reader;
GRANT SELECT ON sales.order_items TO dbtest_reader;
GRANT SELECT ON sales.units_by_country TO dbtest_reader;
GRANT SELECT ON sales.stores TO dbtest_reader;
GRANT SELECT ON sales.web_orders TO dbtest_reader;
