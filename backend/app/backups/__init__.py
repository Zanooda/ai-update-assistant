"""Pre-upgrade backup providers package — registers all built-in providers."""

from app.backups.base import BackupOutcome, BackupRegistry, BaseBackupProvider, RestoreOutcome, execute_backups
from app.backups.docker_backup import DockerBackupProvider
from app.backups.host_snapshot import HostSnapshotProvider
from app.backups.hypervisor import HetznerBackupProvider, ProxmoxBackupProvider
from app.backups.k8s_backup import KubernetesBackupProvider
from app.backups.kubevirt import KubeVirtBackupProvider

__all__ = [
    "BackupOutcome",
    "BackupRegistry",
    "BaseBackupProvider",
    "DockerBackupProvider",
    "HetznerBackupProvider",
    "HostSnapshotProvider",
    "KubeVirtBackupProvider",
    "KubernetesBackupProvider",
    "ProxmoxBackupProvider",
    "RestoreOutcome",
    "execute_backups",
]
