#!/usr/bin/env python3
"""Teacher ensemble: LightGBM + XGBoost (GPU when present) with CPU fallback.

Trained on f0..f29 ONLY - metadata is programmatically excluded. Emits
calibrated soft probabilities (Platt on the calibration split) used to
supervise every student, plus a gain-share importance audit.
"""
import sys
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from control_plane.v2 import schema_v2  # noqa: E402

FEATS = schema_v2.FEATURE_COLUMNS


def _cuda():
    try:
        import subprocess

        return subprocess.run(["nvidia-smi"], capture_output=True).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _fit_lgbm(X, y, sw):
    import lightgbm as lgb

    m = lgb.LGBMClassifier(n_estimators=200, learning_rate=0.08, num_leaves=63,
                          subsample=0.9, colsample_bytree=0.9, random_state=0,
                          n_jobs=4, verbose=-1)
    m.fit(X, y, sample_weight=sw)
    return "lightgbm", m


def _fit_xgb(X, y, sw):
    import xgboost as xgb

    m = xgb.XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.08, subsample=0.9,
        colsample_bytree=0.9, tree_method="hist",
        device="cuda" if _cuda() else "cpu", random_state=0,
        eval_metric="logloss")
    m.fit(X, y, sample_weight=sw)
    return "xgboost", m


def _fit_histgb(X, y, sw):
    from sklearn.ensemble import HistGradientBoostingClassifier

    m = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.08,
                                       max_leaf_nodes=63, random_state=0)
    m.fit(X, y, sample_weight=sw)
    return "sklearn_histgb", m


class Teacher:
    def __init__(self):
        self.models = []
        self.cal_a, self.cal_b = 1.0, 0.0

    def fit(self, X, y, sample_weight):
        assert X.shape[1] == len(FEATS), "teacher must see exactly f0..f29"
        for fn in (_fit_lgbm, _fit_xgb, _fit_histgb):
            try:
                name, m = fn(X, y, sample_weight)
            except Exception as exc:  # noqa: BLE001 - optional stack
                print("teacher: %s unavailable (%s)" % (fn.__name__, exc),
                      file=sys.stderr)
                continue
            self.models.append((name, m))
        if not self.models:
            raise RuntimeError("no teacher backend available")
        return self

    def raw_proba(self, X):
        ps = [m.predict_proba(X)[:, 1] for _, m in self.models]
        return np.mean(ps, axis=0)

    def calibrate(self, Xcal, ycal):
        if len(set(int(v) for v in ycal)) < 2:
            # temporal split can leave calibration single-class: keep raw
            self.cal_a, self.cal_b = 1.0, 0.0
            return self
        from sklearn.linear_model import LogisticRegression

        p = np.clip(self.raw_proba(Xcal), 1e-6, 1 - 1e-6)
        z = np.log(p / (1 - p))
        lr = LogisticRegression().fit(z[:, None], ycal)
        self.cal_a = float(lr.coef_[0][0])
        self.cal_b = float(lr.intercept_[0])
        return self

    def predict_proba(self, X):
        p = np.clip(self.raw_proba(X), 1e-6, 1 - 1e-6)
        z = np.log(p / (1 - p))
        return 1.0 / (1.0 + np.exp(-(self.cal_a * z + self.cal_b)))

    def importance_audit(self, top=10, warn_share=0.45):
        shares = {}
        for name, m in self.models:
            imp = getattr(m, "feature_importances_", None)
            if imp is None:
                continue
            imp = np.asarray(imp, dtype=np.float64)
            if imp.sum() <= 0:
                continue
            share = imp / imp.sum()
            for i, v in enumerate(share):
                shares.setdefault(FEATS[i], []).append(float(v))
        agg = {k: round(float(np.mean(v)), 6) for k, v in shares.items()}
        ranked = sorted(agg.items(), key=lambda kv: kv[1], reverse=True)[:top]
        warnings = [f for f, s in agg.items() if s > warn_share]
        return {"top": ranked, "warn_share": warn_share,
                "warnings_over_share": warnings}
