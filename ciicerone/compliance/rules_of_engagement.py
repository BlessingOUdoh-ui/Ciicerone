"""Rules of Engagement (RoE) Engine for controlled simulations.

Defines what attackers are allowed to do, validates simulation
actions against engagement boundaries, and enforces guardrails.

Issue: #195
Owner: BlessingOUdoh-ui (SOC Lead)
Track: Rules of Engagement & SOC Runbooks (Month 4)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Set
from uuid import uuid4

logger = logging.getLogger(__name__)


class EngagementStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    TERMINATED = "terminated"


@dataclass
class EngagementRule:
    """Single rule within an engagement."""
    rule_id: str
    description: str
    allowed: bool = True
    techniques: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    data_scope: List[str] = field(default_factory=list)


@dataclass
class RulesOfEngagement:
    """Complete RoE configuration for a simulation exercise."""
    engagement_id: str
    name: str
    description: str = ""
    status: EngagementStatus = EngagementStatus.DRAFT
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    authorized_attackers: List[str] = field(default_factory=list)
    rules: List[EngagementRule] = field(default_factory=list)
    created_by: str = ""
    created_at: datetime = field(default_factory=datetime.utcnow)

    def is_active(self) -> bool:
        """Check if engagement is currently active."""
        if self.status != EngagementStatus.ACTIVE:
            return False
        now = datetime.utcnow()
        if self.start_time and now < self.start_time:
            return False
        if self.end_time and now > self.end_time:
            return False
        return True

    def add_rule(self, rule: EngagementRule) -> None:
        """Add a rule to this engagement."""
        self.rules.append(rule)
        logger.info(f"Added rule {rule.rule_id} to engagement {self.engagement_id}")

    def get_allowed_techniques(self) -> Set[str]:
        """Return set of all allowed MITRE technique IDs."""
        allowed = set()
        for rule in self.rules:
            if rule.allowed:
                allowed.update(rule.techniques)
        return allowed

    def get_blocked_techniques(self) -> Set[str]:
        """Return set of explicitly blocked technique IDs."""
        blocked = set()
        for rule in self.rules:
            if not rule.allowed:
                blocked.update(rule.techniques)
        return blocked


class RulesOfEngagementEngine:
    """Validates simulation actions against active RoE configurations."""

    def __init__(self):
        self._engagements: Dict[str, RulesOfEngagement] = {}

    def create_engagement(self, name: str, created_by: str,
                          description: str = "") -> RulesOfEngagement:
        """Create a new RoE engagement."""
        roe = RulesOfEngagement(
            engagement_id=str(uuid4()),
            name=name,
            description=description,
            created_by=created_by,
        )
        self._engagements[roe.engagement_id] = roe
        logger.info(f"Created RoE engagement {roe.engagement_id}: {name}")
        return roe

    def get_engagement(self, engagement_id: str) -> Optional[RulesOfEngagement]:
        """Retrieve an engagement by ID."""
        return self._engagements.get(engagement_id)

    def validate_action(self, engagement_id: str, attacker_id: str,
                        technique_id: str, target: str) -> Dict[str, any]:
        """Validate if a simulation action is permitted under RoE.

        Args:
            engagement_id: Active engagement identifier
            attacker_id: Attacker/agent identifier
            technique_id: MITRE ATT&CK technique ID
            target: Target resource identifier

        Returns:
            Dict with allowed (bool), reason (str), engagement_id
        """
        roe = self._engagements.get(engagement_id)
        if not roe:
            return {
                "allowed": False,
                "reason": f"Engagement {engagement_id} not found",
                "engagement_id": engagement_id,
            }

        if not roe.is_active():
            return {
                "allowed": False,
                "reason": f"Engagement {engagement_id} is not active (status: {roe.status.value})",
                "engagement_id": engagement_id,
            }

        if attacker_id not in roe.authorized_attackers:
            return {
                "allowed": False,
                "reason": f"Attacker {attacker_id} is not authorized for this engagement",
                "engagement_id": engagement_id,
            }

        blocked = roe.get_blocked_techniques()
        if technique_id in blocked:
            return {
                "allowed": False,
                "reason": f"Technique {technique_id} is explicitly blocked by RoE",
                "engagement_id": engagement_id,
            }

        allowed = roe.get_allowed_techniques()
        if allowed and technique_id not in allowed:
            return {
                "allowed": False,
                "reason": f"Technique {technique_id} is not in the allowed technique list",
                "engagement_id": engagement_id,
            }

        return {
            "allowed": True,
            "reason": "Action permitted under active RoE",
            "engagement_id": engagement_id,
        }

    def list_active_engagements(self) -> List[RulesOfEngagement]:
        """Return all currently active engagements."""
        return [e for e in self._engagements.values() if e.is_active()]

    def terminate_engagement(self, engagement_id: str,
                            reason: str = "") -> bool:
        """Terminate an active engagement."""
        roe = self._engagements.get(engagement_id)
        if not roe:
            return False
        roe.status = EngagementStatus.TERMINATED
        logger.info(f"Terminated engagement {engagement_id}: {reason}")
        return True
