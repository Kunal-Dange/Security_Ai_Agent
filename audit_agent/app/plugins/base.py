from abc import ABC, abstractmethod
from app.models import AuditContext, Evidence


class AuditPlugin(ABC):
    """A collector for account-wide (global) evidence."""
    name: str

    @abstractmethod
    def collect(self, context: AuditContext) -> list[Evidence]:
        raise NotImplementedError


class RegionalAuditPlugin(AuditPlugin):
    """A collector that runs once per region.

    A failure in one region (AccessDenied, an SCP, an endpoint error) is recorded
    on the context and the remaining regions are still collected.
    """

    def collect(self, context: AuditContext) -> list[Evidence]:
        out = []
        for region in context.regions:
            try:
                out.extend(self.collect_region(context, region))
            except Exception as exc:
                context.record_region_error(self.name, region, exc)
        return out

    @abstractmethod
    def collect_region(self, context: AuditContext, region: str) -> list[Evidence]:
        raise NotImplementedError
