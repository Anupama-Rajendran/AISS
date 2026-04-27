"""
Stable module for CombinedPipeline — must live here (not in train.py __main__)
so joblib can deserialise the class when loaded by uvicorn.
"""
from __future__ import annotations

import numpy as np


class CombinedPipeline:
    """
    Wraps sklearn pipeline + structural feature combiner.
    Saved as a single joblib object.

    Defined here (not in train.py) so the pickle path is always
    `prescreener.model_def.CombinedPipeline`, which survives
    reloads under uvicorn / multiprocessing.
    """

    def __init__(self, tfidf_lr, feature_lr, meta_lr):
        self.tfidf_lr   = tfidf_lr     # text-only sklearn Pipeline
        self.feature_lr = feature_lr   # structural-features-only Pipeline
        self.meta_lr    = meta_lr      # meta-learner LogisticRegression

    def predict_proba_combined(self, text: str, struct_features: np.ndarray) -> np.ndarray:
        """Returns shape (1, 2) probability array — [P(safe), P(scam)]."""
        p_text   = self.tfidf_lr.predict_proba([text])           # (1, 2)
        p_struct = self.feature_lr.predict_proba(struct_features) # (1, 2)
        meta_input = np.hstack([p_text, p_struct])               # (1, 4)
        return self.meta_lr.predict_proba(meta_input)            # (1, 2)
