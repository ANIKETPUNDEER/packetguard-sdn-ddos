# PacketGuard

PacketGuard is an SDN DDoS detection and mitigation prototype built with Ryu, OpenFlow 1.3, Mininet, Open vSwitch, and a Random Forest classifier. This repository contains the controller, Mininet topology, training pipeline, bounded experiment drivers, and dashboard.

## Measured lab result

One completed 20-second Mininet run used the `intent` controller mode with four private UDP senders and a 1 Mbps aggregate configured rate. The receiver measured the following:

| Mode | Duration | Benign TCP goodput | UDP received goodput | Hosts / switches | Repetitions |
|---|---:|---:|---:|---:|---:|
| Intent, attack present | 20 s | 64.22 Mbps | 0.83 Mbps aggregate | 16 / 4 | 1 |

UDP goodput is the sum of the four server-observed sender rates. This is a single run, not a statistical comparison. It demonstrates the lab can run the intent controller while benign TCP and bounded UDP traffic are present; it does not establish mitigation effectiveness, scaling behavior, or performance across repeated runs. Raw values and run configuration are in `results/live-complete/iperf_summary.json` and `results/live-complete/run_metadata.json` when those local evidence files are available.

The software-only simulator output under `results/` is generated from synthetic flows. It is kept separate from Mininet measurements and must not be read as network performance evidence.

## Architecture

```mermaid
flowchart LR
    A[Mininet hosts\nbenign TCP + bounded UDP] --> S[OVS switches\nOpenFlow 1.3]
    S <-->|Packet-In / flow stats| C[Ryu controller]
    C --> F[Feature extraction]
    F --> M[Random Forest model]
    M --> P[Policy\nallow / throttle / block]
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

- The live measurement above is one 20-second run in one isolated Mininet/OVS environment.
- The model and simulator results do not establish performance on production networks or generalization beyond the evaluated dataset.
- The compact dataset omits protocol and destination port; use full CICFlowMeter exports if those features are needed.
- The controller's attack scope is a reserved private prefix. Validate and change that scope before adapting the code to another lab.
- Mininet results are testbed measurements, not measurements of a physical network.
