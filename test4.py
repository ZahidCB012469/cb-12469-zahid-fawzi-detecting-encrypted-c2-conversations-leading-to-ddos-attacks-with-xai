import joblib, pandas as pd, numpy as np, shap
m = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib')
s = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib')
f = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib')
explainer = shap.TreeExplainer(m)

def test(d, fb, im, is_, ix, in_, fp, dr):
    _df = pd.DataFrame([[d, fb[0], fb[1], im, is_, ix, in_, fp, dr]], columns=f)
    dfs = s.transform(_df)
    p = m.predict_proba(dfs)[0][1]
    
    sv = explainer.shap_values(dfs)
    if isinstance(sv, list):
        sv = sv[1][0]
    else:
        sv = sv[0]
    top_indices = np.argsort(np.abs(sv))[::-1][:3]
    print(f"MalProb: {p*100:.1f}% | SHAP: " + ", ".join([f"{f[i]} ({sv[i]:.3f})" for i in top_indices]))

# We know the USERS output matches this for 202:
# MalProb: 84.0% | SHAP: directionality_ratio (0.183), packet_count_bwd (0.071), iat_max (0.053)

test(100, (0, 12), 40, 15, 60, 20, 15/40, 0.0)

