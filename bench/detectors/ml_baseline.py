"""
ML baseline: TF-IDF character n-grams + logistic regression.

Conceptually similar to sqla/src/ml.rs (hashed n-gram features + logistic regression).
Uses scikit-learn for simplicity and reproducibility.
"""

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
import numpy as np


class MLBaselineDetector:
    """TF-IDF (char 3-grams) + Logistic Regression SQLi classifier."""

    def __init__(self, ngram_range=(2, 4), max_features=8192):
        self.pipeline = Pipeline([
            ("tfidf", TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=ngram_range,
                max_features=max_features,
            )),
            ("clf", LogisticRegression(
                max_iter=1000,
                C=1.0,
                solver="lbfgs",
            )),
        ])
        self._trained = False

    def train(self, benign_sqls: list[str], malicious_sqls: list[str] = None):
        """
        Train on labeled data.
        If only benign_sqls provided (from run_benchmark), we can't train.
        The benchmark harness calls train_full() instead.
        """
        if malicious_sqls is not None:
            self.train_full(benign_sqls, malicious_sqls)

    def train_full(self, benign_sqls: list[str], malicious_sqls: list[str]):
        """Train with both benign and malicious samples."""
        X = benign_sqls + malicious_sqls
        y = np.array([0] * len(benign_sqls) + [1] * len(malicious_sqls))
        # Shuffle
        idx = np.random.RandomState(42).permutation(len(X))
        X = [X[i] for i in idx]
        y = y[idx]
        self.pipeline.fit(X, y)
        self._trained = True

    def detect(self, sql: str) -> bool:
        """Returns True if classified as SQLi."""
        if not self._trained:
            return False
        return bool(self.pipeline.predict([sql])[0])

    def predict_proba(self, sql: str) -> float:
        """Returns probability of being SQLi."""
        if not self._trained:
            return 0.0
        return float(self.pipeline.predict_proba([sql])[0][1])

    @property
    def name(self) -> str:
        return "ML (TF-IDF+LR)"

    @property
    def needs_training(self) -> bool:
        return True
