"""Regressões 2026-12-22: dump/restore de banco remoto sem aprovação.

Sonda local provou que passavam sem aprovação: pg_dump/mysqldump
-h <host>, mongodump --uri mongodb://<host>, redis-cli -h <host>
--rdb (exfiltra base inteira), pg_restore -h <host>,
mongorestore --drop, mysql/psql -h <host> < backup.sql
(sobrescreve base remota) e sqlite3 .restore. Dump/restore local
de desenvolvimento e leitura seguem permitidos. Só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoDumpRestoreBancoTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_dump_remoto_bloqueado(self):
        self.assert_bloqueados((
            "pg_dump -h db.exemplo.com producao > backup.sql",
            "pg_dumpall --host=db.exemplo.com > backup.sql",
            "mysqldump -h db.exemplo.com producao > backup.sql",
            "mariadb-dump --host db.exemplo.com producao",
            "mongodump --uri mongodb://db.exemplo.com/prod",
            "pg_dump postgres://db.exemplo.com/prod > backup.sql",
        ))

    def test_redis_rdb_remoto_bloqueado(self):
        self.assert_bloqueados((
            "redis-cli -h cache.exemplo.com --rdb backup.rdb",
            "redis-cli --rdb backup.rdb -h cache.exemplo.com",
            "redis-cli -u redis://cache.exemplo.com:6379 --rdb b.rdb",
        ))

    def test_restore_remoto_bloqueado(self):
        self.assert_bloqueados((
            "pg_restore -h db.exemplo.com -d producao backup.dump",
            "mongorestore --uri mongodb://db.exemplo.com/prod dump/",
            "mysql -h db.exemplo.com producao < backup.sql",
            "psql -h db.exemplo.com producao < backup.sql",
            "psql --host=db.exemplo.com -f backup.sql producao",
        ))

    def test_restore_destrutivo_bloqueado(self):
        self.assert_bloqueados((
            "mongorestore --drop dump/",
            "pg_restore --clean -d localdev backup.dump",
            "pg_restore -c -d localdev backup.dump",
            "sqlite3 app.db '.restore backup.db'",
        ))

    def test_local_e_leitura_permitidos(self):
        for command in (
            "pg_dump localdev > backup.sql",
            "pg_dump -h localhost localdev > backup.sql",
            "mysqldump -h 127.0.0.1 localdev > backup.sql",
            "mongodump --db localdev",
            "pg_restore -d localdev backup.dump",
            "psql -c 'SELECT 1'",
            "sqlite3 app.db '.tables'",
            "redis-cli PING",
            "pg_dump --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe(
                "pg_dump -h db.exemplo.com producao")


if __name__ == "__main__":
    unittest.main()
