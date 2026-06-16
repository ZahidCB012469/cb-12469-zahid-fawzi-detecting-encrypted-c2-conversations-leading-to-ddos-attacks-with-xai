import joblib, pandas as pd, numpy as np
m = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib')
s = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib')
f = ['flow_duration', 'packet_count_fwd', 'packet_count_bwd', 'iat_mean', 'iat_std', 'iat_max', 'iat_min', 'flow_periodicity', 'directionality_ratio']

def get_p(dur, bwd, im, ist, imax, imin):
    df = pd.DataFrame([[dur, 0, bwd, im, ist, imax, imin, ist/im if im!=0 else 0, 0.0]], columns=f)
    return m.predict_proba(s.transform(df))[0][1]

print("Max Prob:", max(get_p(d, 12, im, is_, ix, in_) 
      for d in [5, 50, 400] 
      for im in [0.1, 5, 20, 50]
      for is_ in [0, 5, 20]
      for ix in [0.1, 5, 60]
      for in_ in [0.1, 5, 20]))
