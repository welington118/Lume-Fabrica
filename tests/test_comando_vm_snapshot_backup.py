"""Regressões 2026-12-22: destruição de VM/snapshot/backup sem aprovação.

Sonda local provou que passavam sem aprovação: virsh
destroy/undefine/vol-delete/snapshot-delete, VBoxManage
unregistervm --delete/controlvm poweroff/snapshot delete,
multipass delete --purge/purge/stop, qm/pct destroy/stop
(Proxmox), restic forget/prune, borg delete/prune, zfs
destroy/rollback, btrfs subvolume delete e lvremove/vgremove
— apaga VM, disco, snapshot ou backup inteiro só por trocar o
vagrant/minikube destroy já bloqueados pela CLI do
hipervisor/ferramenta de backup. Leitura e --help seguem
permitidos. Só nomes fictícios, sem rede/VM real.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoVmSnapshotBackupTest(unittest.TestCase):
    def assert_bloqueados(self, commands):
        for command in commands:
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_virsh_bloqueados(self):
        self.assert_bloqueados((
            "virsh destroy exemplo",
            "virsh undefine exemplo --remove-all-storage",
            "virsh vol-delete disco-exemplo pool-exemplo",
            "virsh snapshot-delete exemplo snap1",
            "virsh shutdown exemplo",
            "virsh pool-destroy pool-exemplo",
        ))

    def test_vbox_multipass_bloqueados(self):
        self.assert_bloqueados((
            "VBoxManage unregistervm exemplo --delete",
            "VBoxManage controlvm exemplo poweroff",
            "VBoxManage snapshot exemplo delete snap1",
            "multipass delete exemplo --purge",
            "multipass purge",
            "multipass stop exemplo",
        ))

    def test_proxmox_bloqueados(self):
        self.assert_bloqueados((
            "qm destroy 999",
            "pct destroy 999",
            "qm stop 999",
            "qm rollback 999 snap1",
        ))

    def test_backup_snapshot_bloqueados(self):
        self.assert_bloqueados((
            "restic forget --prune abc123",
            "restic prune",
            "borg delete repo-exemplo::arquivo-exemplo",
            "borg prune --keep-daily 1 repo-exemplo",
            "zfs destroy pool-exemplo/dataset-exemplo",
            "zfs rollback pool-exemplo/dataset-exemplo@snap1",
            "btrfs subvolume delete /mnt/exemplo",
            "lvremove /dev/vg-exemplo/lv-exemplo",
            "vgremove vg-exemplo",
        ))

    def test_leitura_help_permitidos(self):
        for command in (
            "virsh list --all",
            "virsh dominfo exemplo",
            "VBoxManage list vms",
            "multipass list",
            "multipass info exemplo",
            "qm list",
            "restic snapshots",
            "borg list repo-exemplo",
            "zfs list",
            "btrfs subvolume list /mnt",
            "lvs",
            "virsh destroy --help",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("virsh destroy exemplo")
        with self.assertRaises(PolicyError):
            assert_command_safe("restic forget abc123")


if __name__ == "__main__":
    unittest.main()
