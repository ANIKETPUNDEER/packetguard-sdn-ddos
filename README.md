# PacketGuard

PacketGuard is an SDN DDoS detection and mitigation prototype built with Ryu, OpenFlow 1.3, Mininet, Open vSwitch, and a Random Forest classifier. This repository contains the controller, Mininet topology, training pipeline, bounded experiment drivers, and dashboard.

## Measured lab result

16 hosts and 4 switches, about 10 Mbps UDP flood, 20 s runs, 5 runs per setup (mean values).

| Setup | Benign TCP (Mbps) | % of baseline | Attack delivered (Mbps) |
|---|---:|---:|---:|
| No attack | 19.03 | 100% | 0 |
| Attack, no mitigation | 9.45 | 50% | 9.97 |
| Per-flow rules | 16.22 | 85% | 1.72 |
| Intent rules | 16.17 | 85% | 2.11 |

![Benign TCP retention](results/final/plots/benign_retention.png)

Raw data: [results/final](results/final). The Block tier was not triggered in these runs. The no-mitigation setup also keeps the controller in the data path, so the gap reflects forwarding mode as well as mitigation.

## Architecture

```mermaid
flowchart LR
    A[Mininet hosts<br/>benign TCP + bounded UDP] --> S[OVS switches<br/>OpenFlow 1.3]
    S <-->|Packet-In / flow stats| C[Ryu controller]
    C --> F[Feature extraction]
    F --> M[Random Forest model]
    M --> P[Policy<br/>allow / throttle / block]
    P -->|flow rules and meters| S
    C --> T[REST telemetry API]
    T --> D[Interactive dashboard]
    E[Training data] --> L[ML training pipeline]
    L --> M
```

## Project layout

- `controller/packetguard_ryu.py` — Ryu controller, telemetry, and mitigation rules
- `topology/packetguard_topo.py` — four-switch Mininet topology with 12 benign and four reserved attack hosts
- `ml/train_model.py` — CICFlowMeter CSV loading, model training, and evaluation
- `experiments/run_lab.py` — bounded live Mininet experiment and evidence collection
- `experiments/compare_setups.py` — repeated baseline / none / per-flow / intent comparison
- `experiments/scale_test.py` — source-address scale experiment
- `experiments/dashboard_server.py` and `frontend/` — interactive dashboard
- `data/README.md` — dataset source, schema, and limitations

## Dataset

The compact `CIC-DDoS2019-15C-test.csv` file is excluded from Git by `.gitignore`; it is not included in a fresh clone. Download the 15-feature derivative from [RonaldoMPF/CIC-DDoS2019-15C on Hugging Face](https://huggingface.co/datasets/RonaldoMPF/CIC-DDoS2019-15C), select the 120,000-row test CSV, and place it at `data/CIC-DDoS2019-15C-test.csv`. See `data/README.md` for the reduced schema and limitations. It omits protocol and destination port, which the loader supplies as zero, so a model trained on it cannot learn those distinctions.

To train and evaluate:

```bash
python ml/train_model.py --dataset data/CIC-DDoS2019-15C-test.csv --output artifacts
```

The output is a local artifact under `artifacts/`; model files are not committed.

## Linux / WSL setup

Run the live SDN experiments in Ubuntu or WSL with Mininet and Open vSwitch available. From the project root:

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch iperf3 python3.8-venv
sudo systemctl enable --now openvswitch-switch
python3.8 -m venv .venv
source .venv/bin/activate
pip install -r requirements-sdn.txt
```

Train the model as above, then start the controller in one terminal:

```bash
source .venv/bin/activate
ryu-manager --ofp-tcp-listen-port 6653 controller/packetguard_ryu.py
```

In another terminal, run one bounded test:

```bash
source .venv/bin/activate
sudo .venv/bin/python experiments/run_lab.py --duration 20 --udp-rate 1M --output results/live
```

The experiment runs only inside its private Mininet topology, uses no spoofed source addresses, and writes run metadata, traffic output, controller samples, and flow dumps under the output directory. Plot a run with:

```bash
python experiments/plot_results.py --input results/live --output results/live/plots
```

To view the dashboard, start `python experiments/dashboard_server.py --port 8000` and open `http://localhost:8000`.

## Repeated comparisons

The comparison runner writes raw per-run evidence and a summary only after all requested runs succeed:

```bash
sudo -v
source .venv/bin/activate
python experiments/compare_setups.py --duration 20 --repetitions 5 --max-attempts 2
```

For source-scale measurements:

```bash
sudo -v
source .venv/bin/activate
python experiments/scale_test.py --duration 20 --repetitions 3 --max-attempts 2
```

Both experiments are bounded to Mininet and do not spoof addresses. Review each generated `run_metadata.json` and raw logs alongside any aggregate summary. A failed or incomplete experiment is not evidence for a comparison claim.

## Scope and limitations

- The table reports means from five 20-second runs per setup in one isolated Mininet/OVS environment.
- These testbed results do not establish performance on production networks or generalization beyond the evaluated dataset.
- The compact dataset omits protocol and destination port; use full CICFlowMeter exports if those features are needed.
- The controller's attack scope is a reserved private prefix. Validate and change that scope before adapting the code to another lab.
- Mininet results are testbed measurements, not measurements of a physical network.
