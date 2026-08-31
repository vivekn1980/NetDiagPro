from abc import ABC, abstractmethod
from models.result_models import TestResult, TargetInfo

class BaseTest(ABC):
    """
    Abstract base class for all diagnostic tests.
    """
    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def execute(self, target_info: TargetInfo) -> TestResult:
        """
        Execute diagnostic test against target_info and return TestResult.
        """
        pass
