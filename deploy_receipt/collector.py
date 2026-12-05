"""Coleta somente leitura do que roda em cada VPS, via SSH + `receipt-collect`."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import yaml

from .models import HostObservation, RunningContainer

PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
SERVICE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")


class CollectError(Exception):
    pass


@dataclass(frozen=True)
class HostConfig:
    name: str
    host: str
    port: int = 22
    user: str = "receipt"
    key: str | None = None
    known_hosts: str | None = None
    project: str = "app"
    timeout: float = 10.0
    services: tuple[str, ...] | None = None  # None = todos os serviços aprovados

    def __post_init__(self) -> None:
        if not isinstance(self.project, str) or not PROJECT_RE.match(self.project):
            raise ValueError(f"{self.name}: nome de projeto compose inválido: {self.project!r}")
        if self.services is not None:
            services = tuple(self.services)
            if not services or not all(isinstance(s, str) and SERVICE_RE.match(s) for s in services):
                raise ValueError(f"{self.name}: lista 'services' inválida: {self.services!r}")
            object.__setattr__(self, "services", services)


def load_inventory(path: Path) -> list[HostConfig]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise CollectError(f"não foi possível ler o inventário {path}: {e}") from e
    if not isinstance(data, dict):
        raise CollectError(f"inventário precisa ser um mapa com 'hosts': {path}")
    defaults = data.get("defaults") or {}
    hosts = data.get("hosts") or []
    if not isinstance(defaults, dict) or not isinstance(hosts, list) or not hosts:
        raise CollectError(f"inventário sem hosts válidos: {path}")
    base = path.parent
    out = []
    names = set()
    for i, h in enumerate(hosts, 1):
        if not isinstance(h, dict):
            raise CollectError(f"{path}: host #{i} precisa ser um mapa")
        merged = {**defaults, **h}
        for k in ("key", "known_hosts"):
            if merged.get(k):
                p = Path(merged[k]).expanduser()
                merged[k] = str(p if p.is_absolute() else (base / p).resolve())
        try:
            cfg = HostConfig(**merged)
        except (TypeError, ValueError) as e:
            raise CollectError(f"{path}: host #{i} inválido: {e}") from e
        if cfg.name in names:
            raise CollectError(f"{path}: host duplicado: {cfg.name}")
        names.add(cfg.name)
        out.append(cfg)
    return out


def parse_collect_output(text: str) -> tuple[RunningContainer, ...]:
    """Converte a saída do `receipt-collect` em containers. Linha inválida = erro (nunca ignorar)."""
    containers: list[dict] = []
    images: dict[str, list[str]] = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        kind, _, payload = line.partition(" ")
        try:
            obj = json.loads(payload)
        except json.JSONDecodeError as e:
            raise CollectError(f"linha {n} da coleta não é JSON: {line[:80]!r}") from e
        if not isinstance(obj, dict):
            raise CollectError(f"linha {n} da coleta não é um objeto JSON")
        if kind == "C":
            containers.append(obj)
        elif kind == "I":
            digests = obj.get("repo_digests") or []
            if not isinstance(digests, list) or not all(isinstance(d, str) for d in digests):
                raise CollectError(f"linha {n} da coleta com repo_digests inválido")
            images[obj["id"]] = digests
        else:
            raise CollectError(f"linha {n} da coleta com tipo desconhecido: {kind!r}")

    out = []
    for c in containers:
        service = c.get("service")
        if not isinstance(service, str) or not SERVICE_RE.match(service):
            # Nunca "adivinhar" o serviço pelo nome do container.
            raise CollectError(
                f"container {c.get('name')!r} sem label de serviço compose válido: {service!r}"
            )
        if c["image_id"] not in images:
            raise CollectError(f"imagem {c['image_id']} do container {c['name']} não foi inspecionada")
        out.append(
            RunningContainer(
                service=service,
                container=c["name"].lstrip("/"),
                image_ref=c["image_ref"],
                image_id=c["image_id"],
                repo_digests=tuple(images[c["image_id"]]),
            )
        )
    return tuple(sorted(out, key=lambda r: (r.service, r.container)))


class Runner(Protocol):
    def __call__(self, cfg: HostConfig, command: str) -> str: ...


def ssh_runner(cfg: HostConfig, command: str) -> str:
    import paramiko

    client = paramiko.SSHClient()
    # Nunca aceitar chave de host desconhecida em silêncio.
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    if cfg.known_hosts:
        client.load_host_keys(cfg.known_hosts)
    else:
        client.load_system_host_keys()
    try:
        client.connect(
            cfg.host,
            port=cfg.port,
            username=cfg.user,
            key_filename=cfg.key,
            timeout=cfg.timeout,
            banner_timeout=cfg.timeout,
            auth_timeout=cfg.timeout,
            allow_agent=False,
            look_for_keys=cfg.key is None,
        )
        _, stdout, stderr = client.exec_command(command, timeout=cfg.timeout * 3)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        status = stdout.channel.recv_exit_status()
        if status != 0:
            raise CollectError(f"receipt-collect saiu com {status}: {err.strip()[:200]}")
        return out
    finally:
        client.close()


def collect(hosts: Iterable[HostConfig], runner: Runner | Callable[[HostConfig, str], str] = ssh_runner):
    """Coleta de todos os hosts. Falha num host vira observação 'não coletado', nunca 'verificado'."""
    observations = []
    for cfg in hosts:
        try:
            text = runner(cfg, f"receipt-collect {cfg.project}")
            observations.append(
                HostObservation(
                    host=cfg.name,
                    reachable=True,
                    containers=parse_collect_output(text),
                    expected_services=cfg.services,
                )
            )
        except Exception as e:  # noqa: BLE001 - qualquer falha de coleta é reportada, não engolida
            observations.append(
                HostObservation(host=cfg.name, reachable=False, error=f"{type(e).__name__}: {e}")
            )
    return observations
