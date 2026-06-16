# Cooja -> Gateway -> Central Monitor (Live)

This guide connects your Cooja simulation to live gateway detection and monitor alerts.

## 1) Start Cooja simulation

Open:

- `/home/ioht22/contiki-ng/FYP/cooja_demo/fyp-cooja-central-monitor.csc`

Run simulation until motes form routes.

## 2) Start border-router host bridge

In a terminal on gateway host, run tunslip for the border router serial port:

```bash
cd /home/ioht22/contiki-ng/examples/rpl-border-router
make connect-router
```

After this, verify interface (commonly `tun0`) exists:

```bash
ip a
```

## 3) Start central monitor on separate PC

```bash
cd /home/ioht22/contiki-ng/FYP/scripts
python3 central_monitor_listener.py --host 0.0.0.0 --port 12000
```

## 4) Start live gateway detector on gateway host

```bash
cd /home/ioht22/contiki-ng/FYP/scripts
/home/ioht22/contiki-ng/FYP/.venv/bin/python gateway_cooja_live_detector.py \
  --iface tun0 \
  --model /home/ioht22/contiki-ng/FYP/improved_encrypted_c2_model.joblib \
  --monitor-host <MONITOR_PC_IP> \
  --monitor-port 12000 \
  --ml-threshold 0.80 \
  --reputation-threshold 0.65
```

## 5) Optional blocking mode

Use only on testbed and with care:

```bash
sudo /home/ioht22/contiki-ng/FYP/.venv/bin/python gateway_cooja_live_detector.py \
  --iface tun0 \
  --model /home/ioht22/contiki-ng/FYP/improved_encrypted_c2_model.joblib \
  --monitor-host <MONITOR_PC_IP> \
  --monitor-port 12000 \
  --enable-block --dry-run-block
```

Remove `--dry-run-block` to apply real ip6tables drop rules.

## Notes

- Reputation module receives only raw feature values, not ML outputs.
- Alerts include feature-based reasons (`ml_top_reasons`) and final `action`.
- If monitor is unreachable, gateway still logs local decisions.
