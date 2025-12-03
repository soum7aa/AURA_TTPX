# detection/anomaly_model.py
try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    IsolationForest = None

import numpy as np

class SimpleAnomalyModel:
    def __init__(self):
        if SKLEARN_AVAILABLE:
            self.model = IsolationForest(contamination=0.01, random_state=42)
        else:
            self.model = None
        self._trained = False

    def train(self, X):
        if SKLEARN_AVAILABLE and self.model is not None:
            self.model.fit(X)
            self._trained = True
        else:
            # sklearn not available, always use fallback
            self._trained = False

    def predict(self, features):
        arr = np.array(features).reshape(1, -1)
        if not self._trained or not SKLEARN_AVAILABLE:
            # fallback heuristics: cpu > 80 or mem > 60
            cpu, mem = arr[0][0], arr[0][1]
            return -1 if (cpu>80 or mem>60) else 1
        return int(self.model.predict(arr)[0])

    def score(self, features):
        if not self._trained or not SKLEARN_AVAILABLE:
            return 0.0
        return float(self.model.decision_function(np.array(features).reshape(1,-1))[0])
