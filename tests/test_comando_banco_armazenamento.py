"""Regressões 2026-12-22: banco/armazenamento destrutivo sem aprovação.

Sonda local provou que passavam sem aprovação: "redis-cli FLUSHALL",
"mongosh db.dropDatabase()", SQL "TRUNCATE users"/"DELETE FROM users"
(sem WHERE), "rclone purge", "aws s3 sync --delete", "gsutil rm",
"firebase firestore:delete", "supabase db reset", "prisma migrate
reset", "rails db:drop", "manage.py flush" e "alembic downgrade
base". Leitura e DELETE com WHERE seguem permitidos. Tudo local,
sem rede, só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoBancoArmazenamentoTest(unittest.TestCase):
    def test_banco_apagar_tudo_bloqueado(self):
        for command in (
            "redis-cli FLUSHALL",
            "redis-cli -n 0 FLUSHDB",
            "mongosh app --eval 'db.dropDatabase()'",
            "mongosh --eval 'db.users.drop()'",
            "mongosh --eval 'db.dropCollection(\"users\")'",
            "psql -c 'TRUNCATE users'",
            "psql -c 'DELETE FROM users;'",
            "mysql -e 'DELETE FROM users'",
            "sqlite3 app.db 'DELETE FROM users'",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_armazenamento_remoto_bloqueado(self):
        for command in (
            "rclone purge remote:bucket",
            "rclone delete remote:bucket --rmdirs",
            "rclone sync ./dist remote:bucket",
            "aws s3 sync ./dist s3://bucket --delete",
            "gsutil rm -r gs://bucket/**",
            "gsutil -m rm -r gs://bucket/pasta",
            "gcloud storage rm -r gs://bucket/pasta",
            "firebase firestore:delete --all-collections",
            "bq rm -r -f dataset",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_reset_migracao_bloqueado(self):
        for command in (
            "supabase db reset --linked",
            "npx prisma migrate reset --force",
            "bin/rails db:drop",
            "bundle exec rake db:reset",
            "python manage.py flush --noinput",
            "django-admin flush",
            "alembic downgrade base",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_leitura_e_delete_com_where_permitidos(self):
        for command in (
            "redis-cli PING",
            "redis-cli INFO",
            "mongosh --eval 'db.users.countDocuments()'",
            "psql -c 'SELECT count(*) FROM users'",
            "psql -c 'DELETE FROM users WHERE id=1'",
            "truncate --help",
            "rclone ls remote:bucket",
            "gsutil ls gs://bucket",
            "gcloud storage ls gs://bucket",
            "bq ls",
            "supabase db diff",
            "npx prisma migrate status",
            "bin/rails db:migrate:status",
            "python manage.py showmigrations",
            "alembic current",
            "firebase firestore:indexes",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("redis-cli FLUSHALL")
        with self.assertRaises(PolicyError):
            assert_command_safe("rclone purge remote:bucket")


if __name__ == "__main__":
    unittest.main()
