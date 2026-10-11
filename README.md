# spectral-ddos

Виявлення DDoS/DoS-аномалій у мережевому трафіку методами спектральної теорії графів
(магістерська робота).

Трафік ділиться на часові вікна, для кожного вікна будується граф мережевої взаємодії
(вершини — IP-адреси), і за спектральними характеристиками цього графа детектор без учителя
визначає аномальні вікна та локалізує жертву атаки.

## Дизайн

Специфікація: [docs/superpowers/specs/2026-10-11-spectral-ddos-design.md](docs/superpowers/specs/2026-10-11-spectral-ddos-design.md)

## Конвеєр

```
PCAP → (етап 1) агрегати ребер по вікнах → (етап 2) спектральні ознаки → (етап 3) детектори, метрики, рисунки
```

| Етап | Скрипт | Вихід |
|---|---|---|
| 1 | `scripts/extract_edges.py` | `data/edges/<day>_w<dt>.parquet`, `data/windows/<day>_w<dt>.parquet` |
| 2 | `scripts/compute_features.py` | `results/features/<run_id>.parquet` |
| 3 | `scripts/run_experiments.py` | `results/metrics/*.csv`, `results/figures/*.pdf` |

## Дані

CIC-IDS2017 (PCAP): https://www.unb.ca/cic/datasets/ids-2017.html — завантажується вручну в `data/raw/`.
