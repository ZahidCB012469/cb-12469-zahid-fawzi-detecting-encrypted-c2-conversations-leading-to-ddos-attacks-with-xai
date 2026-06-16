import joblib, pandas as pd, numpy as np
m = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib')
s = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib')
f = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib')
explainer = __import__('shap').TreeExplainer(m)

# 203 BEACON: exactly 5s apart (std=0 or small, max~5)
df_203 = pd.DataFrame([ [5.0, 0.1, 5.2, 4.9, 0.02] ], columns=f)
df_203_scaled = s.transform(df_203)
print("203 BEACON:", m.predict_proba(df_203_scaled)[0])

# 202 BENIGN: 20-60s apart randomly (mean~40, std~15, max~60)
df_202 = pd.DataFrame([ [40.0, 15.0, 60.0, 20.0, 15.0/40.0] ], columns=f)
df_202_scaled = s.transform(df_202)
print("202 BENIGN:", m.predict_proba(df_202_scaled)[0])

