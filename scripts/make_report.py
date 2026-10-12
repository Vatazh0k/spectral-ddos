#!/usr/bin/env python3
"""Збирає таблиці розділу 4 з CSV експериментів.

Кожна таблиця підписана файлом, з якого взята, щоб будь-яке число в роботі можна було
прослідкувати до джерела. Відсутній експеримент не вигадується: у звіті так і написано.

Звіт читає всі файли експерименту, а не перший: поруч лежать прогони для Δt = 10, 30 і 60 с
(`E1_w10.csv`, `E1_w30.csv`, ...), а також прогони з окремих підкаталогів (`wednesday/E2.csv`).
Перший за алфавітом файл підмінив би основний прогін абляцією, і число в тексті мовчки
походило б не звідти. Підкаталоги теж проглядаються, а підпис містить шлях відносно
`--metrics-dir`.

Колонки, яких файл не має (старий прогін, чужий експеримент), не зупиняють звіт: таблиця
будується з наявних, а відсутні названо прямо під нею; якщо без них таблиця не має змісту,
замість неї стоїть рядок про те, чого бракує.

Приклад:
    .venv/bin/python scripts/make_report.py --metrics-dir results/metrics --out docs/results/chapter4.md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Callable

import pandas as pd

MISSING = "—"
"""Нечислове значення (NaN) у таблиці: величина не визначена або не збережена у файлі."""

Lines = list[str]


def experiment_files(metrics_dir: Path, prefix: str) -> list[Path]:
    """Усі CSV експерименту: `E1.csv` і `E1_*.csv`, у тому числі з підкаталогів.

    `E10.csv` не є E1, тож після префікса дозволені лише кінець імені або підкреслення.
    """
    if not metrics_dir.is_dir():
        return []
    return sorted(
        path
        for path in metrics_dir.rglob(f"{prefix}*.csv")
        if path.stem == prefix or path.stem.startswith(f"{prefix}_")
    )


def read_experiment(path: Path) -> tuple[pd.DataFrame | None, str]:
    """(таблиця, пояснення). Таблиці немає, якщо файл порожній або не читається."""
    try:
        frame = pd.read_csv(path)
    except pd.errors.EmptyDataError:
        return None, "файл порожній"
    except (ValueError, OSError) as error:  # ParserError і UnicodeDecodeError — підвиди ValueError
        return None, f"файл не вдалося прочитати ({type(error).__name__})"
    if frame.empty:
        return None, "у файлі лише заголовок, жодного рядка"
    return frame, ""


def format_cell(value: object, floats: str) -> str:
    if pd.isna(value):
        return MISSING
    if pd.api.types.is_float(value):
        return floats.format(value)
    return str(value).replace("|", "\\|")


def markdown_table(frame: pd.DataFrame, floats: str = "{:.3f}") -> str:
    header = "| " + " | ".join(str(c) for c in frame.columns) + " |"
    rule = "|" + "|".join("---" for _ in frame.columns) + "|"
    rows = [
        "| " + " | ".join(format_cell(value, floats) for value in record) + " |"
        for record in frame.itertuples(index=False)
    ]
    return "\n".join([header, rule, *rows])


def names(columns: list[str]) -> str:
    return ", ".join(f"`{c}`" for c in columns)


def absent(frame: pd.DataFrame, columns: tuple[str, ...] | list[str]) -> list[str]:
    return [c for c in columns if c not in frame.columns]


def unavailable(title: str, name: str, missing: list[str]) -> Lines:
    """Рядок замість таблиці, яку неможливо побудувати: що саме відсутнє й де."""
    return [f"Таблицю «{title}» не побудовано: у `{name}` бракує колонок {names(missing)}.", ""]


def missing_note(name: str, missing: list[str], consequence: str) -> Lines:
    """Примітка під таблицею, побудованою без частини колонок."""
    if not missing:
        return []
    return [f"У `{name}` бракує колонок {names(missing)}: {consequence}.", ""]


def condition_keys(frame: pd.DataFrame) -> list[str]:
    """Колонки, що розрізняють експерименти, результати яких не можна усереднювати.

    Сценарії не усереднюються ніколи (S1, S2, S4 при тому самому N — різні експерименти), а
    інтенсивність — коли в якомусь сценарії їх кілька (як у plot_e1, де панель на кожну пару).
    Типова інтенсивність сценарію одна, тож вона колонкою не стає.
    """
    keys = [c for c in ("scenario",) if c in frame.columns]
    if "volume_ratio" in frame.columns:
        groups = (
            [g for _, g in frame.groupby("scenario", dropna=False)]
            if "scenario" in frame.columns
            else [frame]
        )
        if any(g["volume_ratio"].nunique(dropna=False) > 1 for g in groups):
            keys.append("volume_ratio")
    return keys


def numeric(frame: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    """Копія колонок із числами; нечислове значення стає NaN, а не падінням усього звіту."""
    return frame[columns].apply(pd.to_numeric, errors="coerce")


def mean_by(frame: pd.DataFrame, keys: list[str], values: list[str]) -> pd.DataFrame:
    """Середні значення за ключами та кількість усереднених рядків (n_rows)."""
    data = pd.concat([frame[keys], numeric(frame, values)], axis=1)
    grouped = data.groupby(keys, dropna=False)
    out = grouped[values].mean()
    out["n_rows"] = grouped.size()
    return out.reset_index()


def main_comparison(frame: pd.DataFrame, name: str) -> Lines:
    title = "Головне порівняння: D1 проти B4"
    if "detector" not in frame.columns:
        return unavailable(title, name, ["detector"])
    values = [c for c in ("auc_attack_vs_surge", "recall", "fpr_heldout") if c in frame.columns]
    if not values:
        return unavailable(title, name, ["auc_attack_vs_surge", "recall", "fpr_heldout"])
    shown = frame[frame["detector"].isin(["D1", "B4"])]
    lines: Lines = []
    if shown.empty:
        found = ", ".join(sorted(str(d) for d in frame["detector"].dropna().unique())) or MISSING
        return [f"У `{name}` немає рядків для D1 і B4 (детектори у файлі: {found}).", ""]
    keys = condition_keys(shown) + ["detector"]
    lines += [
        f"Джерело: `{name}`. Середнє за всіма n_bots і seed-ами кожної комбінації; "
        "`n_rows` — скільки рядків усереднено.",
        "",
        markdown_table(mean_by(shown, keys, values)),
        "",
    ]
    lines += missing_note(name, absent(frame, ("scenario",)), "сценарії в таблиці не розрізнено")
    lines += missing_note(
        name,
        absent(frame, ("auc_attack_vs_surge", "recall", "fpr_heldout")),
        "відповідні стовпці в таблиці пропущено",
    )
    lacking = [d for d in ("D1", "B4") if d not in set(shown["detector"])]
    if lacking:
        lines += [f"У `{name}` немає рядків для детектора {names(lacking)}.", ""]
    return lines


def recall_curve(frame: pd.DataFrame, name: str, many: bool) -> Lines:
    title = "Крива recall за кількістю джерел"
    heading = f"### {title}" + (f" — `{name}`" if many else "")
    missing = absent(frame, ("n_bots", "detector", "recall"))
    if missing:
        return [heading, "", *unavailable(title, name, missing)]
    keys = condition_keys(frame) + ["n_bots", "detector"]
    data = pd.concat([frame[keys], numeric(frame, ["recall"])], axis=1)
    spread = {
        "recall_mean": ("recall", "mean"),
        "recall_min": ("recall", "min"),
        "recall_max": ("recall", "max"),
    }
    if "seed" in frame.columns:
        data["seed"] = frame["seed"]
        spread["seeds"] = ("seed", "nunique")
    else:
        spread["n_rows"] = ("recall", "size")
    curve = data.groupby(keys, dropna=False).agg(**spread).reset_index()
    return [
        heading,
        "",
        f"Джерело: `{name}`. Для S5 `n_bots` — сторона блоку k. Розкид — мінімум і максимум "
        "recall за seed-ами.",
        "",
        markdown_table(curve),
        "",
        *missing_note(name, absent(frame, ("scenario",)), "сценарії в таблиці не розрізнено"),
        *missing_note(
            name, absent(frame, ("seed",)), "розкид за seed-ами недоступний, `n_rows` — кількість рядків"
        ),
    ]


RECALL_LEVELS = (("n_recall50", 0.5), ("n_recall90", 0.9))
"""Рівні recall, за яких шукається емпіричний поріг, і назви колонок для них."""

LEVEL_TOLERANCE = 1e-9
"""Запас на похибку округлення: середнє 0.9 із (0.9, 1.0, 1.0, 0.7) у float дає 0.8999999999999999."""


def empirical_threshold(frame: pd.DataFrame, level: float) -> float:
    """Найменше N, за якого середній recall досягає level; NaN, якщо не досягає ніде.

    Середнє беруть за всіма рядками з однаковим n_bots (тобто за seed-ами), тож frame мусить
    містити лише один сценарій і один детектор. Recall, що складається з часток k / n, часто
    лежить рівно на рівні, а середнє в float може опинитися на один ulp нижче нього, тому
    порівняння має запас LEVEL_TOLERANCE: інакше поріг мовчки зсунувся б на крок сітки вправо.
    """
    curve = frame.groupby("n_bots", as_index=False)["recall"].mean().sort_values("n_bots")
    reached = curve[curve["recall"] >= level - LEVEL_TOLERANCE]
    return float(reached["n_bots"].iloc[0]) if len(reached) else float("nan")


def empirical_thresholds(frame: pd.DataFrame, keys: list[str]) -> pd.DataFrame:
    """Колонки n_recall50 і n_recall90 для кожної пари (ключі умов, детектор).

    Різні сценарії й інтенсивності не змішуються (ключі), різні детектори — теж: поріг
    кожного з них свій.
    """
    group_keys = keys + ["detector"]
    data = pd.concat(
        [frame[group_keys], numeric(frame, ["n_bots", "recall"])], axis=1
    ).dropna(subset=["n_bots", "recall"])
    rows = []
    for key, group in data.groupby(group_keys, dropna=False):
        rows.append(
            {
                **dict(zip(group_keys, key)),
                **{name: empirical_threshold(group, level) for name, level in RECALL_LEVELS},
            }
        )
    columns = group_keys + [name for name, _ in RECALL_LEVELS]
    return pd.DataFrame(rows, columns=columns)


def n_star_table(frame: pd.DataFrame, name: str, many: bool) -> Lines:
    title = "Теоретичний поріг N*"
    heading = f"### {title}" + (f" — `{name}`" if many else "")
    if "n_star" not in frame.columns:
        return [heading, "", *unavailable(title, name, ["n_star"])]
    keys = condition_keys(frame)
    values = [c for c in ("n_star", "k_effective", "victim_degree") if c in frame.columns]
    lacking = absent(frame, ("n_bots", "detector", "recall"))
    # кожне різне поєднання окремим рядком: якби N* різнився в межах сценарію, «перше значення»
    # мовчки сховало б решту
    if lacking:
        star = frame[keys + values].drop_duplicates().sort_values(keys or values, ignore_index=True)
        caption = (
            f"Джерело: `{name}`. N* — теоретична оцінка за умовою Т4 для медіанного фону; "
            "емпірична крива виявлення — у таблиці вище. Прочерк означає, що величина не "
            "визначена або не збережена (для S5 єдиної жертви немає)."
        )
        extra = missing_note(name, lacking, "емпіричні пороги n_recall50 і n_recall90 не обчислено")
    else:
        detector_keys = keys + ["detector"]
        star = (
            frame[detector_keys + values]
            .drop_duplicates()
            .merge(empirical_thresholds(frame, keys), how="left", on=detector_keys)
            .sort_values(detector_keys, ignore_index=True)
        )
        caption = (
            f"Джерело: `{name}`. N* — теоретична оцінка за умовою Т4 для медіанного фону й "
            "спектрального детектора D1; для решти детекторів вона лише довідкова. "
            "`n_recall50` і `n_recall90` — найменше N, за якого середній за seed-ами recall "
            "досягає 0.5 і 0.9; точність порога обмежена кроком сітки N, а прочерк означає, що "
            "рівень не досягнуто на жодному N сітки. Якщо N* лежить правіше за `n_recall50`, "
            "умова виявлюваності консервативна, як і заявлено в розділі 4.6 специфікації; якщо "
            "лівіше — заявлена консервативність не підтверджується, і це треба написати в тексті "
            "роботи. Прочерк в інших стовпцях означає, що величина не визначена або не збережена "
            "(для S5 єдиної жертви немає, тож N* не визначений)."
        )
        extra = []
    return [
        heading,
        "",
        caption,
        "",
        markdown_table(star),
        "",
        *extra,
        *missing_note(name, absent(frame, ("k_effective", "victim_degree")), "стовпці пропущено"),
    ]


def build_e1(frame: pd.DataFrame, name: str, many: bool) -> Lines:
    return [
        *main_comparison(frame, name),
        *recall_curve(frame, name, many),
        *n_star_table(frame, name, many),
    ]


REAL_ATTACK_COLUMNS = (
    "detector",
    "precision",
    "recall",
    "f1",
    "fpr_all_windows",
    "mean_delay_windows",
    "top1_accuracy",
    "top3_accuracy",
)


def build_e2(frame: pd.DataFrame, name: str, many: bool) -> Lines:
    present = [c for c in REAL_ATTACK_COLUMNS if c in frame.columns]
    if not any(c != "detector" for c in present):
        return unavailable("Реальні атаки", name, list(REAL_ATTACK_COLUMNS))
    return [
        f"Джерело: `{name}`. Локалізація (`top1_accuracy`, `top3_accuracy`) визначена лише там, "
        "де в таблиці ознак є жертва.",
        "",
        markdown_table(frame[present]),
        "",
        *missing_note(name, absent(frame, REAL_ATTACK_COLUMNS), "стовпці пропущено"),
    ]


def build_e3(frame: pd.DataFrame, name: str, many: bool) -> Lines:
    missing = absent(frame, ("ablation", "detector", "recall"))
    if missing:
        return unavailable("Абляції", name, missing)
    # сценарії не усереднюються (так само, як у plot_e3)
    keys = [c for c in ("scenario",) if c in frame.columns] + ["ablation", "detector"]
    return [
        f"Джерело: `{name}`. Середній recall за всіма n_bots і seed-ами; `n_rows` — скільки "
        "рядків усереднено.",
        "",
        markdown_table(mean_by(frame, keys, ["recall"])),
        "",
        *missing_note(name, absent(frame, ("scenario",)), "сценарії в таблиці не розрізнено"),
    ]


def build_e4(frame: pd.DataFrame, name: str, many: bool) -> Lines:
    if "seconds" not in frame.columns:
        return unavailable("Вартість вікна", name, ["seconds"])
    present = [c for c in ("n_nodes", "n_edges", "seconds") if c in frame.columns]
    values = numeric(frame, present)
    values["seconds × 1000 (мс)"] = values["seconds"] * 1000.0  # у роботі вартість подана в мс
    stats = values.describe().T
    stats["count"] = stats["count"].astype(int)
    stats = stats.rename_axis("величина").reset_index()
    return [
        f"Джерело: `{name}`. Розподіл за вікнами; `seconds` — час обчислення ознак одного вікна.",
        "",
        markdown_table(stats, "{:.4f}"),
        "",
        *missing_note(name, absent(frame, ("n_nodes", "n_edges")), "рядки пропущено"),
    ]


SECTIONS: tuple[tuple[str, str, Callable[[pd.DataFrame, str, bool], Lines]], ...] = (
    ("E1", "Головне порівняння: D1 проти B4", build_e1),
    ("E2", "Реальні атаки", build_e2),
    ("E3", "Абляції", build_e3),
    ("E4", "Вартість вікна", build_e4),
)


def experiment_section(
    metrics_dir: Path, prefix: str, title: str, build: Callable[[pd.DataFrame, str, bool], Lines]
) -> Lines:
    parts: Lines = [f"## {title} ({prefix})", ""]
    files = experiment_files(metrics_dir, prefix)
    if not files:
        reason = "" if metrics_dir.is_dir() else f" (каталогу `{metrics_dir}` не знайдено)"
        return parts + [
            f"Результатів {prefix} у `{metrics_dir}` немає — експеримент ще не прогнано{reason}.",
            "",
        ]
    for path in files:
        name = path.relative_to(metrics_dir).as_posix()
        frame, problem = read_experiment(path)
        if frame is None:
            parts += [f"Джерело: `{name}` — {problem}; таблиць не побудовано.", ""]
            continue
        try:
            parts += build(frame, name, len(files) > 1)
        except (KeyError, ValueError, TypeError) as error:
            # крайня межа захисту: дивний файл не мусить забирати з собою решту звіту, але й
            # мовчки зникнути не може, тож причину видно і в звіті, і в stderr
            message = f"{type(error).__name__}: {error}"
            print(f"увага: {name}: {message}", file=sys.stderr)
            parts += [f"Таблиці з `{name}` не вдалося побудувати ({message}).", ""]
    return parts


def main() -> None:
    ap = argparse.ArgumentParser(description="таблиці розділу 4 з результатів експериментів")
    ap.add_argument("--metrics-dir", default="results/metrics")
    ap.add_argument("--out", default="docs/results/chapter4.md")
    args = ap.parse_args()

    metrics_dir = Path(args.metrics_dir)
    parts: Lines = ["# Таблиці до розділу 4", ""]
    for prefix, title, build in SECTIONS:
        parts += experiment_section(metrics_dir, prefix, title, build)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(parts) + "\n", encoding="utf-8")
    print(f"готово: {out}")


if __name__ == "__main__":
    main()
