"""Package inventory diffing. Pure functions, no database access."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

Action = Literal["added", "removed", "changed"]


@dataclass(frozen=True, slots=True)
class PackageChange:
    action: Action
    name: str
    arch: str
    old_version: str | None
    new_version: str | None


def _index(packages: Iterable[Mapping[str, Any]]) -> dict[tuple[str, str], str]:
    return {(p["name"], p.get("arch", "")): p["version"] for p in packages}


def diff_inventory(
    old: Iterable[Mapping[str, Any]], new: Iterable[Mapping[str, Any]]
) -> list[PackageChange]:
    """Return the changes from `old` to `new`, sorted by name then arch.

    Packages are keyed by (name, arch): multiarch hosts can have the same name twice.
    """
    before, after = _index(old), _index(new)
    changes: list[PackageChange] = []
    for key in sorted(before.keys() | after.keys()):
        name, arch = key
        was, now = before.get(key), after.get(key)
        if was is None:
            changes.append(PackageChange("added", name, arch, None, now))
        elif now is None:
            changes.append(PackageChange("removed", name, arch, was, None))
        elif was != now:
            changes.append(PackageChange("changed", name, arch, was, now))
    return changes
