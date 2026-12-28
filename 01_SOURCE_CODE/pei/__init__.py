"""
DEVFORGE PEI-01A — Progressive Engineering Intelligence Foundation Package
"""

from .adaptation_readiness import AdaptationReadinessAssessment, ModelAdaptationReadinessAssessor
from .architecture_intelligence import (
    ARCH_SCENARIO_TYPES,
    ArchitectureQualityReport,
    SystemArchitectureEngine,
    SystemArchitectureProposal,
)
from .cross_project_synthesis import (
    CrossProjectPattern,
    CrossProjectSynthesisEngine,
    CrossProjectSynthesisSummary,
    KnowledgeRelationship,
    StageBReconciliationSummary,
    StageCDiscoveryReport,
    UNIFIED_KNOWLEDGE_CATEGORIES,
    UnifiedKnowledgeRecord,
)
from .dataset_candidates import (
    ALLOWED_REVIEW_STATES,
    DATASET_CATEGORIES,
    LanguageDatasetCandidate,
    LanguageDatasetCandidateManager,
)
from .debugging_intelligence import DEBUG_STAGES, DebugCycleRecord, DebuggingIntelligenceEngine
from .intent_analyzer import ENGINEERING_INTENT_CATEGORIES, EngineeringIntentAnalyzer, EngineeringIntentResult
from .language_intelligence import LanguageArtifactIntelligence, MultiLanguageIntelligenceEngine
from .mcp_learning_pipeline import (
    CurationOutcome,
    ExtractedKnowledgeUnit,
    LearningPipelineRunSummary,
    MCP04_MIGRATION_ID,
    McpContinuousLearningOrchestrator,
    McpEvidenceExtractor,
    McpKnowledgeCurator,
    TAXONOMY_15_CATEGORIES,
    TAXONOMY_15_TO_UNIFIED,
    apply_mcp04_migration,
    rollback_mcp04_migration,
)
from .mcp_practical_eval import (
    IndependentPracticalEvaluator,
    PRACTICAL_EVAL_LEVELS,
    PracticalEvalOutcome,
    PracticalEvalTask,
)
from .knowledge_retriever import (
    ConflictAnalysis,
    EngineeringKnowledgeRetriever,
    KnowledgeRetrievalBundle,
    RETRIEVAL_STAGES,
    RetrievalContext,
    RetrievedKnowledgeItem,
)
from .learning_engine import EngineeringEventInput, EngineeringLearningEngine, LearningOutcome
from .post_project_report import (
    ClassifiedFinding,
    LEARNING_EVIDENCE_CLASSIFICATIONS,
    PostProjectLearningReport,
    PostProjectLearningReportGenerator,
    TechnologyLearningAssessment,
)
from .technology_decision import (
    AlternativeAssessment,
    ArchitectureDecisionRecord,
    ProjectConstraints,
    TechnologyDecisionEngine,
    TechnologyEvaluationResult,
)
from .technology_registry import TECH_STATUSES, TechnologyRecord, TechnologyRegistry
from .verification_evaluator import (
    EvidenceArtifact,
    UnresolvedDefect,
    VERIFICATION_STATES,
    VerificationAssessment,
    VerificationEvaluator,
)

__all__ = [
    "ALLOWED_REVIEW_STATES",
    "ARCH_SCENARIO_TYPES",
    "AUTHORIZED_CONVERSATION_IDS",
    "AUTHORIZED_WORKSPACE_PATHS",
    "AdaptationReadinessAssessment",
    "AdaptiveEngineeringOrchestrator",
    "AdaptiveEngineeringResult",
    "AlternativeAssessment",
    "CurationOutcome",
    "ExtractedKnowledgeUnit",
    "IndependentPracticalEvaluator",
    "LearningPipelineRunSummary",
    "MCP04_MIGRATION_ID",
    "McpContinuousLearningOrchestrator",
    "McpEvidenceExtractor",
    "McpKnowledgeCurator",
    "PRACTICAL_EVAL_LEVELS",
    "PracticalEvalOutcome",
    "PracticalEvalTask",
    "TAXONOMY_15_CATEGORIES",
    "TAXONOMY_15_TO_UNIFIED",
    "apply_mcp04_migration",
    "rollback_mcp04_migration",
    "ArchitectureDecisionRecord",
    "ArchitectureQualityReport",
    "AtomicEngineeringTask",
    "BizNexusIngestionSummary",
    "BizNexusKnowledgeExtractor",
    "ClassifiedFinding",
    "CodeArtifactAnalysis",
    "ConflictAnalysis",
    "CrossProjectPattern",
    "CrossProjectSynthesisEngine",
    "CrossProjectSynthesisSummary",
    "DATASET_CATEGORIES",
    "DEBUG_STAGES",
    "DebugCycleRecord",
    "DebuggingIntelligenceEngine",
    "ENGINEERING_INTENT_CATEGORIES",
    "EngineeringEventInput",
    "EngineeringIntentAnalyzer",
    "EngineeringIntentResult",
    "EngineeringKnowledgeRetriever",
    "EngineeringLearningEngine",
    "EngineeringPlan",
    "EngineeringPlanner",
    "EvidenceArtifact",
    "GOVERNANCE_DECISION_STATUSES",
    "GovernanceDecisionRecord",
    "HistoricalEpisode",
    "HistoricalIngestionReport",
    "HistoricalKnowledgeCurator",
    "HistoricalRedactor",
    "HistoricalSourceRegistry",
    "HoviraIngestionSummary",
    "HoviraKnowledgeExtractor",
    "KnowledgeRelationship",
    "KnowledgeRetrievalBundle",
    "LEARNING_EVIDENCE_CLASSIFICATIONS",
    "LanguageArtifactIntelligence",
    "LanguageDatasetCandidate",
    "LanguageDatasetCandidateManager",
    "LearningOutcome",
    "ModelAdaptationReadinessAssessor",
    "MultiLanguageIntelligenceEngine",
    "PEI_SCOPE_CLASSIFICATIONS",
    "PhpSqlKnowledgeParser",
    "PostProjectLearningReport",
    "PostProjectLearningReportGenerator",
    "ProjectConstraints",
    "RETRIEVAL_STAGES",
    "RetrievalContext",
    "RetrievedKnowledgeItem",
    "SellerPilotIngestionSummary",
    "SellerPilotKnowledgeExtractor",
    "StageBReconciliationSummary",
    "StageCDiscoveryReport",
    "StreamingTranscriptExtractor",
    "SystemArchitectureEngine",
    "SystemArchitectureProposal",
    "TECH_STATUSES",
    "TWELVE_ENGINEERING_STAGES",
    "TechnologyLearningAssessment",
    "UNIFIED_KNOWLEDGE_CATEGORIES",
    "UnifiedKnowledgeRecord",
    "TechnologyDecisionEngine",
    "TechnologyEvaluationResult",
    "TechnologyRecord",
    "TechnologyRegistry",
    "UnresolvedDefect",
    "VERIFICATION_STATES",
    "VerificationAssessment",
    "VerificationEvaluator",
]

_LAZY_SUBMODULES = {
    "BizNexusIngestionSummary": ".biznexus_curriculum",
    "BizNexusKnowledgeExtractor": ".biznexus_curriculum",
    "GOVERNANCE_DECISION_STATUSES": ".biznexus_curriculum",
    "GovernanceDecisionRecord": ".biznexus_curriculum",
    "PEI_SCOPE_CLASSIFICATIONS": ".biznexus_curriculum",
    "HistoricalIngestionReport": ".historical_curator",
    "HistoricalKnowledgeCurator": ".historical_curator",
    "AUTHORIZED_CONVERSATION_IDS": ".historical_ingestion",
    "AUTHORIZED_WORKSPACE_PATHS": ".historical_ingestion",
    "CodeArtifactAnalysis": ".historical_ingestion",
    "HistoricalEpisode": ".historical_ingestion",
    "HistoricalRedactor": ".historical_ingestion",
    "HistoricalSourceRegistry": ".historical_ingestion",
    "PhpSqlKnowledgeParser": ".historical_ingestion",
    "StreamingTranscriptExtractor": ".historical_ingestion",
    "HoviraIngestionSummary": ".hovira_curriculum",
    "HoviraKnowledgeExtractor": ".hovira_curriculum",
    "SellerPilotIngestionSummary": ".sellerpilot_curriculum",
    "SellerPilotKnowledgeExtractor": ".sellerpilot_curriculum",
    "AtomicEngineeringTask": ".planner",
    "EngineeringPlan": ".planner",
    "EngineeringPlanner": ".planner",
    "TWELVE_ENGINEERING_STAGES": ".planner",
    "AdaptiveEngineeringOrchestrator": ".orchestrator",
    "AdaptiveEngineeringResult": ".orchestrator",
}


def __getattr__(name: str):
    mod_rel = _LAZY_SUBMODULES.get(name)
    if mod_rel is not None:
        import importlib

        mod = importlib.import_module(mod_rel, __name__)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
