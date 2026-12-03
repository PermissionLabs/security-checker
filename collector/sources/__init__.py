"""Source collectors. Each collector returns a SourceResult and never raises;
failures are recorded in source_status so that "zero items" and "fetch
failed" stay distinguishable."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SourceResult:
    source_id: str
    status: str = "ok"            # ok | empty | partial | error | skipped
    items: list = field(default_factory=list)
    signals: list = field(default_factory=list)
    reference: dict = field(default_factory=dict)
    http_status: int | None = None
    truncated: bool = False
    note: str | None = None
    error: str | None = None
    # enrichment maps shared with other stages
    extra: dict = field(default_factory=dict)
