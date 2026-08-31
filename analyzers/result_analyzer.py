import datetime
from typing import List, Optional
from models.result_models import TestResult
from models.analysis_models import DiagnosticAnalysis, Finding, ConfidenceLevel, RootCauseCategory
from analyzers.observation_extractor import ObservationExtractor
from analyzers.correlation_engine import CorrelationEngine
from analyzers.health_scorer import HealthScorer
from analyzers.recommendation_engine import RecommendationEngine

class ResultAnalyzer:
    """
    Main Phase 2 diagnostic analyzer entry point.
    Synthesizes Phase 1-5 TestResult objects into structured DiagnosticAnalysis models.
    """

    def __init__(self):
        self.correlation_engine = CorrelationEngine()

    def analyze(self, results: List[TestResult]) -> DiagnosticAnalysis:
        if not results:
            return DiagnosticAnalysis(
                overall_status="UNKNOWN",
                health_score=0,
                primary_finding=None,
                findings=[],
                observations=[],
                inferences=[],
                recommendations=[],
                root_cause_categories=[],
                confidence=ConfidenceLevel.LOW,
                analyzed_tests_count=0,
                timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                sub_scores={}
            )

        # 1. Extract factual observations
        observations = ObservationExtractor.extract_observations(results)

        # 2. Correlate rules to discover findings
        findings = self.correlation_engine.analyze(results, observations)

        # Attach generated recommendations to findings
        all_recommendations = RecommendationEngine.generate_recommendations(findings)

        # 3. Calculate health score and independent sub-scores
        health_score, overall_status = HealthScorer.calculate_score(results)
        sub_scores = HealthScorer.calculate_sub_scores(results)

        # 4. Extract primary finding & root causes
        primary_finding: Optional[Finding] = findings[0] if findings else None
        root_causes = [f.category for f in findings] if findings else [RootCauseCategory.UNKNOWN]

        # Extract all inferences
        inferences = [f.inference for f in findings if f.inference]

        # Determine overall confidence
        if primary_finding:
            overall_confidence = primary_finding.inference.confidence
        else:
            overall_confidence = ConfidenceLevel.HIGH

        return DiagnosticAnalysis(
            overall_status=overall_status,
            health_score=health_score,
            primary_finding=primary_finding,
            findings=findings,
            observations=observations,
            inferences=inferences,
            recommendations=all_recommendations,
            root_cause_categories=root_causes,
            confidence=overall_confidence,
            analyzed_tests_count=len(results),
            timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            sub_scores=sub_scores
        )
