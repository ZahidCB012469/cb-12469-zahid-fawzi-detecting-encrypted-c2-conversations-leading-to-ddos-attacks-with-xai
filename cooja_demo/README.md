# Cooja Demo Setup (Gateway + Separate Monitor PC)

This folder contains two mote apps:
- `benign-mote.c`: low-frequency benign sender with high jitter
- `beacon-mote.c`: C2-like periodic beacon sender with low jitter

Use these with Contiki-NG `examples/rpl-border-router/border-router.c` in Cooja.

## 1) Build mote firmware

From this folder:

```bash
make TARGET=cooja clean
make TARGET=cooja
```

## 2) Start Cooja

From Contiki-NG root:

```bash
cd /home/ioht22/contiki-ng
make -C tools/cooja
```

Then open Cooja and create a new simulation.

If you want a ready-made layout, import this file directly:

`/home/ioht22/contiki-ng/FYP/cooja_demo/fyp-cooja-central-monitor.csc`

In Cooja: `File -> Open simulation...`

## 3) Add mote types

Add three mote types:
1. Border router: `/home/ioht22/contiki-ng/examples/rpl-border-router/border-router.c`
2. Benign app: `/home/ioht22/contiki-ng/FYP/cooja_demo/benign-mote.c`
3. Beacon app: `/home/ioht22/contiki-ng/FYP/cooja_demo/beacon-mote.c`

Recommended initial mote counts:
- 1 border router
- 6 benign motes
- 2 beacon motes

## 4) Topology and runtime

- Place border router near center.
- Distribute benign motes around center.
- Place beacon motes where links are stable (for periodic behavior).
- Run simulation for at least 10 minutes to accumulate flow windows.

## 5) Monitor integration (separate PC)

On monitor PC:

```bash
cd /home/ioht22/contiki-ng/FYP/scripts
python3 central_monitor_listener.py --host 0.0.0.0 --port 12000
```

On gateway host:

```bash
cd /home/ioht22/contiki-ng/FYP/scripts
python3 gateway_alert_sender_example.py --monitor-host <MONITOR_PC_IP> --monitor-port 12000
```

This validates monitor transport while Cooja traffic is running.

## 6) Expected traffic behavior

- Benign motes: irregular updates roughly every 30-50 seconds.
- Beacon motes: near-periodic callback-like packets every ~5 seconds.

This intentionally creates separation in timing/periodicity features for your improved model.
