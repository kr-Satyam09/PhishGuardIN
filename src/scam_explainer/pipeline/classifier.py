import logging
from pathlib import Path
from typing import Any

import joblib

from scam_explainer.config import settings
from scam_explainer.schemas import ClassifierResult, ScamCategory

logger = logging.getLogger(__name__)


class ScamClassifier:
    """Loads the trained scikit-learn baseline (or falls back gracefully if untrained)."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = model_path or settings.baseline_model_path
        self._artifact: dict[str, Any] | None = None
        self._load_if_present()

    def _load_if_present(self) -> None:
        if self.model_path.exists():
            self._artifact = joblib.load(self.model_path)
            logger.info("Loaded ML classifier from %s", self.model_path)
        else:
            logger.warning(
                "Model file %s not found; running rules-only fallback.", self.model_path
            )

    def predict(self, sanitized_text: str) -> ClassifierResult:
        if self._artifact is None:
            return ClassifierResult(
                scam_probability=0.0,
                predicted_category=ScamCategory.SAFE,
                model_name="untrained_fallback",
            )

        pipeline = self._artifact["pipeline"]
        classes: list[str] = list(pipeline.classes_)
        probs = pipeline.predict_proba([sanitized_text])[0]

        prob_map = dict(zip(classes, probs))
        non_scam_prob = float(prob_map.get(ScamCategory.SAFE.value, 0.0)) + float(
            prob_map.get(ScamCategory.PROMOTIONAL.value, 0.0))
        scam_prob = round(max(0.0, min(1.0, 1.0 - non_scam_prob)), 4)

        best_label = classes[int(probs.argmax())]
        try:
            category = ScamCategory(best_label)
        except ValueError:
            category = ScamCategory.GENERIC_SCAM

        return ClassifierResult(
            scam_probability=scam_prob,
            predicted_category=category,
            model_name=self._artifact.get("model_name", "tfidf_logreg_v1"),
        )
