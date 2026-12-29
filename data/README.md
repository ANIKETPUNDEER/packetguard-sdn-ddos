# Compact CIC-DDoS2019 data

`CIC-DDoS2019-15C-test.csv` is the 9.49 MB test split from the Hugging Face dataset [RonaldoMPF/CIC-DDoS2019-15C](https://huggingface.co/datasets/RonaldoMPF/CIC-DDoS2019-15C). The dataset card describes 600,000 balanced rows across benign traffic and 11 DDoS classes; this file contains 120,000 rows. It is a feature-selected derivative of CIC-DDoS2019, not the original publisher's complete flow export.

The reduced schema includes flow duration, packet rate, forward bytes, and labels, but omits protocol and destination port. The trainer supports it by setting those two inputs to zero. Consequently, models trained from this file rely on traffic statistics and cannot learn protocol/port-specific distinctions. Use the full CICFlowMeter CSVs when those features are required.

Example from the project root:

```bash
python ml/train_model.py --dataset data/CIC-DDoS2019-15C-test.csv --output artifacts
```

The source repository identifies its license as `cc`; verify the dataset card and cite the original CIC-DDoS2019 dataset paper and the derivative dataset's accompanying paper when redistributing or reporting results. The downloaded CSV is excluded from Git by `.gitignore`.
