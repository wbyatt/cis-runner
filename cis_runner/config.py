"""Load and validate the targets configuration file.

Accepts YAML (preferred) or JSON. Shape::

    defaults:
      level: 2
      benchmarks: [db2_v11_host, db2_v11_database]
    targets:
      - name: db2-a
        instance_owner: db2inst1
        instance_home: /database/config/db2inst1
        install_path: /opt/ibm/db2/V11.5
        ssh:   {host: 127.0.0.1, port: 2221, username: root, password: ...}
        db2:   {host: 127.0.0.1, port: 50000, database: TESTDB,
                username: db2inst1, password: ...}
        benchmarks: [db2_v11_host, db2_v11_database]   # optional per-target override

Benchmark ids are versioned: ``db2_v11_*`` are the populated CIS IBM Db2 11
catalogues; ``db2_v12_*`` are scaffolds. Run a v12 scan by listing its ids.

Passwords may be given inline or via ``${ENV_VAR}`` references, which are
expanded from the environment at load time so secrets can stay out of the file.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .models import Db2Config, SSHConfig, Target

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(ValueError):
    pass


@dataclass
class RunConfig:
    targets: list[Target]
    level: int = 2
    benchmarks: list[str] = field(
        default_factory=lambda: ["db2_v11_host", "db2_v11_database"])


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        def repl(m: re.Match) -> str:
            var = m.group(1)
            if var not in os.environ:
                raise ConfigError(f"environment variable {var!r} referenced in "
                                  f"config is not set")
            return os.environ[var]
        return _ENV_RE.sub(repl, value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


def _load_raw(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover
            raise ConfigError("PyYAML is required to read YAML config; install it "
                              "or use a .json config") from exc
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ConfigError("config root must be a mapping")
    return data


def _parse_ssh(raw: Optional[dict]) -> Optional[SSHConfig]:
    if not raw:
        return None
    return SSHConfig(
        host=_req(raw, "host", "ssh"),
        port=int(raw.get("port", 22)),
        username=raw.get("username", "root"),
        password=raw.get("password"),
        key_filename=raw.get("key_filename"),
        timeout=float(raw.get("timeout", 30.0)),
    )


def _parse_db2(raw: Optional[dict]) -> Optional[Db2Config]:
    if not raw:
        return None
    return Db2Config(
        host=_req(raw, "host", "db2"),
        port=int(raw.get("port", 50000)),
        database=_req(raw, "database", "db2"),
        username=_req(raw, "username", "db2"),
        password=raw.get("password"),
        instance=raw.get("instance", "db2inst1"),
        timeout=float(raw.get("timeout", 30.0)),
    )


def _req(raw: dict, key: str, where: str) -> Any:
    if key not in raw or raw[key] in (None, ""):
        raise ConfigError(f"missing required field {key!r} in {where} block")
    return raw[key]


def _parse_target(raw: dict) -> Target:
    if "name" not in raw:
        raise ConfigError("each target requires a 'name'")
    return Target(
        name=raw["name"],
        ssh=_parse_ssh(raw.get("ssh")),
        db2=_parse_db2(raw.get("db2")),
        instance_owner=raw.get("instance_owner", "db2inst1"),
        instance_home=raw.get("instance_home", "/database/config/db2inst1"),
        install_path=raw.get("install_path", "/opt/ibm/db2/V11.5"),
        benchmarks=list(raw.get("benchmarks", [])),
    )


def load_config(path: str | Path) -> RunConfig:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"config file not found: {path}")
    raw = _expand_env(_load_raw(path))

    defaults = raw.get("defaults", {}) or {}
    targets_raw = raw.get("targets")
    if not targets_raw:
        raise ConfigError("config must define at least one target under 'targets'")

    targets = [_parse_target(t) for t in targets_raw]
    names = [t.name for t in targets]
    if len(names) != len(set(names)):
        raise ConfigError(f"duplicate target names: {names}")

    return RunConfig(
        targets=targets,
        level=int(defaults.get("level", 2)),
        benchmarks=list(defaults.get(
            "benchmarks", ["db2_v11_host", "db2_v11_database"])),
    )
