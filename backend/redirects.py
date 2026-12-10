# Module 4 — allow only bounded hostname and navigation evidence.
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field

Host = Annotated[str, Field(min_length=1, max_length=253, pattern=r'^[a-z0-9.\-\[\]:_]+$')]


class Hop(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    from_host: Host | Literal[""] = Field(alias="from")
    to: Host
    type: Literal["HTTP 301", "HTTP 302", "HTTP 303", "HTTP 307", "HTTP 308",
                  "Server", "Client-side", "Meta refresh", "DNR"]
    at: int = Field(ge=0, le=2**53)
    downgrade: bool
    crossSite: bool


class RedirectEvidence(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    hops: list[Hop] = Field(min_length=1, max_length=20)
    known: bool | None
    probability: float | None = Field(ge=0, le=1)
    interaction: bool

    def summary(self):
        return dict(domains=len({h for hop in self.hops for h in (hop.from_host, hop.to) if h}),
                    redirects=sum(h.type != "DNR" for h in self.hops))
