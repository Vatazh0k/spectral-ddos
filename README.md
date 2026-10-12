# spectral-ddos

Виявлення DDoS/DoS-аномалій у мережевому трафіку методами спектральної теорії графів
(магістерська робота).

Трафік ділиться на часові вікна, для кожного вікна будується граф мережевої взаємодії
(вершини — IP-адреси), і за спектральними характеристиками цього графа детектор без учителя
визначає аномальні вікна та локалізує жертву атаки.

## Документи

- Специфікація: [docs/superpowers/specs/2026-10-11-spectral-ddos-design.md](docs/superpowers/specs/2026-10-11-spectral-ddos-design.md)
- План реалізації (18 задач, виконано): [docs/superpowers/plans/2026-10-11-spectral-ddos.md](docs/superpowers/plans/2026-10-11-spectral-ddos.md)
- Обґрунтування численного методу для λ₂: [docs/notes/2026-10-11-lambda2-method.md](docs/notes/2026-10-11-lambda2-method.md)

## Встановлення

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
```

## Конвеєр

```
PCAP → (етап 1) агрегати ребер по вікнах → (етап 2) ознаки вікон → (етап 3) детектори, метрики, рисунки
```

### Етап 1: PCAP → агрегати

```bash
.venv/bin/python scripts/extract_edges.py --pcap data/raw/Monday-WorkingHours.pcap --day monday --dt 30
```

Пише `data/edges/monday_w30.parquet` і `data/windows/monday_w30.parquet`. Читає файл потоково,
тож денні 8–13 ГБ не тримаються в пам'яті. `--max-packets N` робить швидку перевірку на вибірці й
пише окремі файли з суфіксом `_sampleN`, щоб не затерти повний прогін.

### Перед розміткою реальних атак: виміряти зсув часу

Інтервали атак у документації датасету подані в локальному часі, і зсув **міряють, а не вгадують**:

```bash
.venv/bin/python scripts/check_timezone.py --day friday \
    --edges data/edges/friday_w30.parquet --windows data/windows/friday_w30.parquet
```

Скрипт друкує таблицю сканування й найкращий зсув, а також пише рисунок для розділу 4. Якщо трафіку
до жертви немає зовсім, він відмовляється давати відповідь: найімовірніше, IP жертви в константах не
відповідає завантаженому датасету.

### Етап 2: ознаки вікон

```bash
# чистий нормальний день
.venv/bin/python scripts/compute_features.py \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
    --out results/features/monday_clean.parquet --dt 30

# день із реальними атаками (--tz-offset обов'язковий: його взято з попереднього кроку)
.venv/bin/python scripts/compute_features.py \
    --edges data/edges/friday_w30.parquet --windows data/windows/friday_w30.parquet \
    --out results/features/friday_real.parquet --day friday --tz-offset -3 --dt 30

# нормальний день із синтетичним DDoS
.venv/bin/python scripts/compute_features.py \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
    --out results/features/monday_S1_500.parquet \
    --inject S1 --n-bots 500 --victim 192.168.10.50 --positions 20 --seed 0
```

Кожен рядок таблиці ознак несе параметри, якими його отримано: сценарій, кількість ботів,
інтенсивність, тривалість, кількість позицій, seed, довжину вікна і зсув часу.

### Етап 3: експерименти

```bash
# E1: чутливість до кількості джерел та інтенсивності (три seed-и за замовчуванням)
.venv/bin/python scripts/run_experiments.py --experiment E1 \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet --dt-label 30

# E2: реальні атаки, калібрування на чистому дні
.venv/bin/python scripts/run_experiments.py --experiment E2 \
    --normal-features results/features/monday_clean.parquet \
    --features results/features/friday_real.parquet --dt-label 30

# E3: абляції (ваги й leave-one-out); E4: вартість обчислення вікна
.venv/bin/python scripts/run_experiments.py --experiment E3 \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet --dt-label 30
.venv/bin/python scripts/run_experiments.py --experiment E4 \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet --dt-label 30
```

Результати — `results/metrics/E*_w30.csv` і `results/figures/E*_w30.pdf`. Абляція за довжиною вікна
робиться повтором етапів 1–3 для `--dt 10` і `--dt 60`: позначка `--dt-label` входить і в імена
файлів, і в колонку таблиці, тож прогони не затирають одне одного й склеюються за нею.

Таблиці для розділу 4 збирає `scripts/make_report.py`; саме з його виводу числа переносяться в текст:

```bash
.venv/bin/python scripts/make_report.py --metrics-dir results/metrics --out docs/results/chapter4.md
```

Кожна таблиця підписана файлом-джерелом (шлях відносно `--metrics-dir`, підкаталоги теж
проглядаються), а експеримент, якого ще не прогнано, названо у звіті прямо.

## Дані

CIC-IDS2017 (PCAP): https://www.unb.ca/cic/datasets/ids-2017.html — завантажується вручну в
`data/raw/`. Потрібні понеділок (лише нормальний трафік), середа (DoS Hulk, GoldenEye, Slowloris,
Slowhttptest) і п'ятниця (DDoS LOIC); разом близько 32 ГБ.

Покрокова процедура прогону на реальних даних — задача 13 у плані реалізації.
