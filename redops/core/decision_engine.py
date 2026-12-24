from __future__ import annotations

import logging
from redops.llm.base import CompletionOptions

logger = logging.getLogger(__name__)

class DecisionEngine:
    """
    Coordinates between a System 2 (Cloud LLM) and a System 1 (Laya Decision Model).
    The Cloud LLM formulates the structured question, and Laya provides the calibrated answer.
    """
    def __init__(
        self,
        cloud_provider,
        decision_provider,
        cloud_model: str = "gpt-oss:20b-cloud",
        decision_model: str = "llama3.1:latest",
    ):
        self.cloud = cloud_provider
        self.decision = decision_provider
        self.cloud_model = cloud_model
        self.decision_model = decision_model

    def evaluate(self, context: str, objective: str, candidates: list[str], model: str | None = None) -> dict[str, float]:
        """
        Scores candidates by using a cloud model to generate the 'decision' prompt for Laya.
        Returns a mapping of candidate -> score.
        """
        scores = {}
        model = model or self.decision_model

        # Use cloud model to create a calibrated question for each candidate
        prompt = (
            f"You are a Decision Architect. I have a target context and a goal.\n"
            f"Context: {context}\n"
            f"Goal: {objective}\n\n"
            f"I need to evaluate the following candidates: {candidates}\n"
            f"For each candidate, suggest a single, binary 'Yes/No' question that Laya (a decision model) "
            f"can use to determine if that candidate is the optimal next step. "
            f"Return a JSON mapping: {{\"candidate\": \"The Yes/No question\"}}\n"
            f"Example: {{\"nmap\": \"Is the attack surface currently unknown?\"}}"
        )
        
        try:
            # Using the cloud provider's completion
            res = self.cloud.complete(prompt, self.cloud_model, CompletionOptions()).text
            import json
            # Simple extraction of JSON
            start = res.find("{")
            end = res.rfind("}") + 1
            questions = json.loads(res[start:end])
            
            for candidate in candidates:
                question = questions.get(candidate, "Is this the best candidate for the goal?")
                # Now ask Laya
                decision = self.decision.decide(
                    text=context,
                    question=question,
                    options=["Yes", "No"],
                    model=model
                )
                probs = decision.get("probabilities", {})
                scores[candidate] = probs.get("Yes", 0.0)
                
        except Exception as e:
            logger.error("DecisionEngine evaluation failed: %s", e)
            # Fallback: equal scores
            scores = {c: 0.5 for c in candidates}
            
        return scores

    def verify_condition(self, finding_data: str, condition: str, model: str | None = None) -> float | None:
        """
        Uses Laya to verify if a finding satisfies a condition.
        """
        model = model or self.decision_model
        # Use cloud model to refine the condition into a Laya-friendly question
        prompt = (
            f"Convert this success condition: '{condition}'\n"
            f"into a binary Yes/No question for a decision model, given this finding data: {finding_data}.\n"
            f"Return ONLY the question text."
        )
        
        try:
            question = self.cloud.complete(prompt, self.cloud_model, CompletionOptions()).text.strip()
            decision = self.decision.decide(
                text=finding_data,
                question=question,
                options=["Yes", "No"],
                model=model
            )
            return decision.get("probabilities", {}).get("Yes", 0.0)
        except Exception as e:
            logger.error("Condition verification failed: %s", e)
            return None  # unknown: the caller falls back to its deterministic check
