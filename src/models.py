"""
models.py - Data model for a single parsed server log entry.
Defines the LogEntry dataclass used throughout the pipeline:
loader.py produces them, gui_app.py caches them via pickle,
and stats.py consumes them to compute all statistics.
"""
from dataclasses import dataclass
from typing import Optional

@dataclass(slots=True)
class LogEntry:
    """
    Represents one line from an access log, optionally
    enriched with host-mapping data from the CSV file.
    Uses __slots__ (via slots=True) for reduced memory footprint - relevant
    when millions of entries are held in memory during statistics calculation.
    """
    ip: str
    date: str
    method: Optional[str]
    path: Optional[str]
    status: Optional[int]
    size: int
    user_agent: Optional[str]
    hostname: Optional[str] = None
    alias_list: Optional[str] = None
    address_list: Optional[str] = None
    provider: Optional[str] = None

    def is_bot(self):
        if not self.user_agent:
            return False
        bot_patterns = ["bot", "crawler", "spider", "ahrefsbot", "bingbot", "googlebot"]
        user_agent = self.user_agent.lower()
        return any(pattern in user_agent for pattern in bot_patterns)
    def is_error(self):
        return self.status is not None and self.status >= 400
    def is_known_host(self):
        return self.hostname is not None and self.hostname != self.ip
    def has_alias(self):
        return self.alias_list is not None and "Errno" not in self.alias_list