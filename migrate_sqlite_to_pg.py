"""Utilitário para migrar bancos SQLite do BAURUTRAC para PostgreSQL (DATABASE_URL)."""
import argparse
import os
import sqlite3
from pathlib import Path

import db

MAIN_TABLES_ORDER = [
    'clients',
    'users',
    'user_module_permissions',
    'user_audit',
    'user_sessions',
    'vehicles',
    'trackers',
    'tracker_technical',
    'positions',
    'alert_rules',
    'drivers',
    'driver_accounts',
    'work_orders',
    'receiver_log',
    'ibuttons',
    'ibutton_assignments',
    'driver_permissions',
    'driver_events',
    'usage_sessions',
    'driver_order_events',
    'os_audit',
    'os_evidence',
    'fences',
    'os_fences',
    'maint_odometer',
    'maint_plans',
    'maint_history',
    'maint_odo_audit',
    'fuel',
    'driver_profiles',
    'driver_docs',
    'driver_profile_audit',
    'vehicle_profiles',
    'vehicle_docs',
    'vehicle_profile_audit',
    'client_branding',
    'inspections',
    'repair_shops',
    'repairs',
    'availability_events',
    'reservations',
    'vehicle_requests',
    'reservation_trips',
    'notices',
    'notice_recipients',
    'conversations',
    'conversation_messages',
    'finance_expenses',
    'finance_hours',
]


def _sqlite_tables(sq_conn):
    return {
        r[0]
        for r in sq_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }


def _copy_table(sq_conn, pg_raw, table):
    sq_cols = [r[1] for r in sq_conn.execute(f'PRAGMA table_info("{table}")').fetchall()]
    if not sq_cols:
        return 0
    rows = sq_conn.execute(
        'SELECT ' + ', '.join(f'"{c}"' for c in sq_cols) + f' FROM "{table}"'
    ).fetchall()
    if not rows:
        return 0
    cols_sql = ', '.join(f'"{c}"' for c in sq_cols)
    placeholders = ', '.join(['%s'] * len(sq_cols))
    sql = f'INSERT INTO "{table}" ({cols_sql}) VALUES ({placeholders}) ON CONFLICT DO NOTHING'
    with pg_raw.cursor() as cur:
        cur.executemany(sql, [tuple(r) for r in rows])
    return len(rows)


def _sync_sequences(pg_raw):
    with pg_raw.cursor() as cur:
        for table in sorted(db.TABLES_WITH_ID):
            cur.execute(
                f"""
                SELECT CASE
                    WHEN COALESCE((SELECT MAX(id) FROM "{table}"), 0) = 0
                    THEN setval(pg_get_serial_sequence(%s, 'id'), 1, false)
                    ELSE setval(pg_get_serial_sequence(%s, 'id'), (SELECT MAX(id) FROM "{table}"), true)
                END
                """,
                (table, table),
            )


def migrate(main_sqlite, capture_sqlite=None, lab_sqlite=None):
    """Executa a migração completa dos arquivos SQLite informados para o PostgreSQL ativo."""
    if not db.is_postgres():
        raise RuntimeError('Defina DATABASE_URL com uma URL postgresql:// antes de migrar.')
    main_path = Path(main_sqlite)
    if not main_path.is_file():
        raise FileNotFoundError(f'Banco principal não encontrado: {main_path}')

    db.init_postgres_schema()
    counts = {}

    with db.get_conn() as pg_conn:
        pg_raw = pg_conn._raw
        with sqlite3.connect(main_path) as sq_conn:
            available = _sqlite_tables(sq_conn)
            with pg_raw.cursor() as cur:
                cur.execute('ALTER TABLE maint_odometer DISABLE TRIGGER maint_odo_audit_insert')
                cur.execute('ALTER TABLE maint_odometer DISABLE TRIGGER maint_odo_audit_update')
            try:
                for table in MAIN_TABLES_ORDER:
                    if table in available:
                        counts[table] = _copy_table(sq_conn, pg_raw, table)
            finally:
                with pg_raw.cursor() as cur:
                    cur.execute('ALTER TABLE maint_odometer ENABLE TRIGGER maint_odo_audit_insert')
                    cur.execute('ALTER TABLE maint_odometer ENABLE TRIGGER maint_odo_audit_update')

        if capture_sqlite and Path(capture_sqlite).is_file():
            with sqlite3.connect(capture_sqlite) as cap_conn:
                if 'capture' in _sqlite_tables(cap_conn):
                    counts['capture'] = _copy_table(cap_conn, pg_raw, 'capture')

        if lab_sqlite and Path(lab_sqlite).is_file():
            with sqlite3.connect(lab_sqlite) as lab_conn:
                if 'events' in _sqlite_tables(lab_conn):
                    counts['events'] = _copy_table(lab_conn, pg_raw, 'events')

        _sync_sequences(pg_raw)

    return counts


def main():
    parser = argparse.ArgumentParser(description='Migra bancos SQLite do BAURUTRAC para PostgreSQL.')
    parser.add_argument('sqlite_db', help='Caminho para baurutrac.sqlite3')
    parser.add_argument('--capture-db', help='Caminho opcional para capture_0140.sqlite3')
    parser.add_argument('--lab-db', help='Caminho opcional para vehicle_lab_0148.sqlite3')
    args = parser.parse_args()

    counts = migrate(args.sqlite_db, args.capture_db, args.lab_db)
    total = sum(counts.values())
    for table, n in counts.items():
        if n:
            print(f'  {table}: {n} registros processados')
    print(f'Migração concluída ({total} registros processados).')


if __name__ == '__main__':
    main()
