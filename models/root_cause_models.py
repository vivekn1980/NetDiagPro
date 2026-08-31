import uuid
import datetime
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional

from reports.utils.redaction import SensitiveDataRedactor

class CausalRelationship(Enum):
    CAUSES = "CAUSES"
    CONTRIBUTES_TO = "CONTRIBUTES_TO"
    RESULTS_IN = "RESULTS_IN"
    CORRELATES_WITH = "CORRELATES_WITH"
    CONTRADICTS = "CONTRADICTS"
    UNRELATED = "UNRELATED"

class EvidenceStrength(Enum):
    WEAK = "WEAK"
    MODERATE = "MODERATE"
    STRONG = "STRONG"
    VERY_STRONG = "VERY_STRONG"

@dataclass
class CausalNode:
    node_id: str = field(default_factory=lambda: f"node-{uuid.uuid4().hex[:6]}")
    category: str = "UNKNOWN"
    title: str = ""
    description: str = ""
    observed: str = ""
    severity: str = "INFO"
    evidence_strength: EvidenceStrength = EvidenceStrength.MODERATE
    score: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "node_id": self.node_id,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "observed": self.observed,
            "severity": self.severity,
            "evidence_strength": self.evidence_strength.value if isinstance(self.evidence_strength, EvidenceStrength) else str(self.evidence_strength),
            "score": self.score,
            "metadata": self.metadata
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d, "")
        return d

@dataclass
class CausalEdge:
    source_node: str = ""
    target_node: str = ""
    relationship: CausalRelationship = CausalRelationship.CORRELATES_WITH
    weight: float = 1.0
    explanation: str = ""
    evidence_ids: List[str] = field(default_factory=list)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "source_node": self.source_node,
            "target_node": self.target_node,
            "relationship": self.relationship.value if isinstance(self.relationship, CausalRelationship) else str(self.relationship),
            "weight": self.weight,
            "explanation": self.explanation,
            "evidence_ids": self.evidence_ids
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d, "")
        return d

@dataclass
class RootCauseExplanation:
    cause: str = ""
    why_selected: str = ""
    supporting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    contradicting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    downstream_effects: List[str] = field(default_factory=list)
    alternative_causes: List[str] = field(default_factory=list)
    confidence: str = "MEDIUM"
    confidence_factors: List[str] = field(default_factory=list)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "cause": self.cause,
            "why_selected": self.why_selected,
            "supporting_evidence": self.supporting_evidence,
            "contradicting_evidence": self.contradicting_evidence,
            "downstream_effects": self.downstream_effects,
            "alternative_causes": self.alternative_causes,
            "confidence": self.confidence,
            "confidence_factors": self.confidence_factors
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d, "")
        return d

@dataclass
class RemediationStep:
    priority: str = "P2"
    action: str = ""
    reason: str = ""
    expected_effect: str = ""
    verification_step: str = ""
    category: str = "GENERAL"

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "priority": self.priority,
            "action": self.action,
            "reason": self.reason,
            "expected_effect": self.expected_effect,
            "verification_step": self.verification_step,
            "category": self.category
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d, "")
        return d

@dataclass
class RootCauseIntelligence:
    intelligence_id: str = field(default_factory=lambda: f"RCI-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}")
    generated_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    primary_root_cause: Optional[Dict[str, Any]] = None
    primary_confidence: str = "MEDIUM"
    causal_nodes: List[Dict[str, Any]] = field(default_factory=list)
    causal_edges: List[Dict[str, Any]] = field(default_factory=list)
    explanation: Optional[Dict[str, Any]] = None
    secondary_causes: List[Dict[str, Any]] = field(default_factory=list)
    alternative_causes: List[Dict[str, Any]] = field(default_factory=list)
    remediation_plan: List[Dict[str, Any]] = field(default_factory=list)
    incident_narrative: str = ""
    limitations: List[str] = field(default_factory=lambda: [
        "Client-side diagnostic observations are limited to outbound probes and local resolver interfaces.",
        "Server-side internal infrastructure, backend database load, and ISP BGP path changes outside local network hop boundaries cannot be directly inspected."
    ])

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "intelligence_id": self.intelligence_id,
            "generated_at": self.generated_at,
            "primary_root_cause": self.primary_root_cause,
            "primary_confidence": self.primary_confidence,
            "causal_nodes": self.causal_nodes,
            "causal_edges": self.causal_edges,
            "explanation": self.explanation,
            "secondary_causes": self.secondary_causes,
            "alternative_causes": self.alternative_causes,
            "remediation_plan": self.remediation_plan,
            "incident_narrative": self.incident_narrative,
            "limitations": self.limitations
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d)
        return d
