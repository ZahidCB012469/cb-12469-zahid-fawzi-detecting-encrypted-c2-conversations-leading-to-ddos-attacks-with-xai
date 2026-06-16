import joblib, pandas as pd, numpy as np, shap
m = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib')
s = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib')
f = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib')

count = 0
for d in [0.1, 5, 20, 50, 400]:
    for im in [0.01, 0.5, 2, 5, 20]:
        for is_ in [0.0, 1, 5, 20]:
            for ix in [0.01, 1, 5, 60]:
                _df = pd.DataFrame([[d, 0, 12, im, is_, ix, 0.1, is_/im if im>0 else 0, 0.0]], columns=f)
                dfs = s.transform(_df)
                p = m.predict_proba(dfs)[0][1]
                if p > 0.8:
                    print(f"FOUND! Prob: {p*100:.1f}%, d={d}, im={im}, is_={is_}, ix={ix}")
                    count+=1
                    if count>5: break
            if count>5: break
        if count>5: break
    if count>5: break
print("Done")
