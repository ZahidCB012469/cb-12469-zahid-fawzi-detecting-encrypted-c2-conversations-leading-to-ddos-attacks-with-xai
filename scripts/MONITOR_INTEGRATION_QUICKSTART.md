# Central Monitor (Separate PC) Quickstart

This setup uses TCP NDJSON alerts from gateway -> monitor PC.

## 1) Start listener on monitor PC

```bash
python3 central_monitor_listener.py --host 0.0.0.0 --port 9000
```

## 2) Send test alert from gateway PC

```bash
python3 gateway_alert_sender_example.py --monitor-host <MONITOR_IP> --monitor-port 9000
```

## 3) Integrate into your gateway pipeline

When each flow is scored, send one JSON line with:
- timestamp
- flow_id
- ml_pred, ml_proba
- reputation_score
- reputation_inputs (raw features only)
- ml_top_reasons
- action (allow/block)

## Notes

- Keep blocking local to gateway; monitor only receives event records.
- Reconnect per alert (simple) or keep persistent TCP session (higher throughput).
