from typing import List
from models.result_models import TestResult
from models.analysis_models import (
    Finding, Observation, Severity, RootCauseCategory,
    RulePriority, Inference, ConfidenceLevel, Recommendation
)

class OTTRules:
    """
    Phase 5K/5L: OTT Stream & Manifest Rule Module.
    Correlates OTT manifest validity, DRM signaling presence, and variant representations.
    """

    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        has_ott = False
        has_drm = False
        format_name = ""

        for r in results:
            if r.test_name == "OTT Manifest & DRM Diagnostics":
                m = r.metrics or {}
                has_ott = True
                format_name = m.get("format", "")
                has_drm = m.get("has_drm", False)

        if has_ott and not has_drm:
            obs = [o for o in observations if "OTT" in o.category]
            inf = Inference(
                statement=f"OTT manifest '{format_name}' parsed without explicit DRM signaling tags.",
                confidence=ConfidenceLevel.LOW,
                supporting_observations=obs
            )
            rec = Recommendation(
                priority=Severity.INFO,
                action="Verify whether content protection (Widevine/FairPlay/PlayReady) is required for stream delivery.",
                reason="Unprotected streams can be played by clear-key players.",
                evidence=f"Format: {format_name}, DRM: None"
            )
            findings.append(Finding(
                title="Unprotected Clear-Key OTT Manifest Observed",
                severity=Severity.INFO,
                category=RootCauseCategory.OTT_DRM_SIGNALING_MISSING,
                priority=RulePriority.LOW,
                observations=obs,
                inference=inf,
                possible_causes=["Clear-key unencrypted stream delivery", "External license acquisition out-of-band"],
                recommendations=[rec]
            ))

        return findings
