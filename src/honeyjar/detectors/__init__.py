"""Credential detectors, one module per source, and the registry of all of them."""

from __future__ import annotations

from honeyjar.detectors.ai_tools import AiToolsDetector
from honeyjar.detectors.aws import AwsDetector
from honeyjar.detectors.azure import AzureDetector
from honeyjar.detectors.base import Detector
from honeyjar.detectors.cargo import CargoDetector
from honeyjar.detectors.docker import DockerDetector
from honeyjar.detectors.dotenv import DotenvDetector
from honeyjar.detectors.gcloud import GcloudDetector
from honeyjar.detectors.gem import GemDetector
from honeyjar.detectors.gh import GhDetector
from honeyjar.detectors.git import GitDetector
from honeyjar.detectors.history import HistoryDetector
from honeyjar.detectors.kube import KubeDetector
from honeyjar.detectors.npm import NpmDetector
from honeyjar.detectors.pypi import PypiDetector
from honeyjar.detectors.shellrc import ShellRcDetector
from honeyjar.detectors.ssh import SshDetector

# Report order: package registries, code hosting, cloud, infrastructure, keys, loose files.
DETECTORS: tuple[type[Detector], ...] = (
    NpmDetector,
    PypiDetector,
    CargoDetector,
    GemDetector,
    GhDetector,
    GitDetector,
    AwsDetector,
    GcloudDetector,
    AzureDetector,
    DockerDetector,
    KubeDetector,
    SshDetector,
    DotenvDetector,
    ShellRcDetector,
    HistoryDetector,
    AiToolsDetector,
)

__all__ = ["DETECTORS", "Detector", "all_detectors"]


def all_detectors() -> list[Detector]:
    return [cls() for cls in DETECTORS]
