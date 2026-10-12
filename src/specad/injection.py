"""Синтетична інжекція DDoS на рівні агрегатів ребер вікна.

Інжекція працює не з пакетами, а з уже агрегованими ребрами: для моделі графа це
еквівалентно, але значно простіше й швидше. Сценарії S1–S4 описані в специфікації,
розділ 5.2. IP ботів беруться з 198.18.0.0/15 (benchmarking range за RFC 2544),
якого в реальному трафіку немає.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

import numpy as np
import pandas as pd

from .ipaddr import ip_to_int

BOT_NET_START = ip_to_int("198.18.0.0")
BOT_NET_SIZE = 1 << 17

SCENARIO_DEFAULTS: dict[str, dict] = {
    "S1": {"volume_ratio": 1.0, "bytes_per_packet": 500, "max_packets_per_bot": 0},
    "S2": {"volume_ratio": 0.2, "bytes_per_packet": 500, "max_packets_per_bot": 5},
    "S3": {"volume_ratio": 2.0, "bytes_per_packet": 1500, "max_packets_per_bot": 0},
    "S4": {"volume_ratio": 0.5, "bytes_per_packet": 64, "max_packets_per_bot": 2},
}
"""Типові параметри сценаріїв; max_packets_per_bot = 0 означає «без обмеження»."""


@dataclass(frozen=True)
class InjectionConfig:
    """Конфігурація однієї інжекції."""

    scenario: str
    n_bots: int
    victim: int
    volume_ratio: float
    duration: int = 1
    bytes_per_packet: int = 500
    max_packets_per_bot: int = 0
    seed: int = 0


def config_for(scenario: str, n_bots: int, victim: int, **overrides) -> InjectionConfig:
    """Конфігурація сценарію з типовими параметрами, які можна перекрити."""
    if scenario not in SCENARIO_DEFAULTS:
        raise ValueError(f"невідомий сценарій: {scenario!r}, очікується один з {sorted(SCENARIO_DEFAULTS)}")
    if scenario == "S3" and n_bots != 1:
        raise ValueError(f"S3 — це сценарій одного джерела, отримано n_bots={n_bots}")
    base = InjectionConfig(scenario=scenario, n_bots=n_bots, victim=victim, **SCENARIO_DEFAULTS[scenario])
    return replace(base, **overrides) if overrides else base


def bot_ips(n_bots: int, seed: int, exclude: set[int]) -> np.ndarray:
    """n_bots різних IP з 198.18.0.0/15, жодного з exclude. Відтворювано за seed."""
    if n_bots > BOT_NET_SIZE - len(exclude):
        raise ValueError(
            f"потрібно {n_bots} адрес ботів, а діапазон 198.18.0.0/15 дає лише "
            f"{BOT_NET_SIZE - len(exclude)} вільних"
        )
    rng = np.random.default_rng(seed)
    chosen: list[int] = []
    seen: set[int] = set()
    while len(chosen) < n_bots:
        batch = BOT_NET_START + rng.integers(0, BOT_NET_SIZE, size=max(n_bots - len(chosen), 16))
        for ip in batch.tolist():
            if ip in seen or ip in exclude:
                continue
            seen.add(ip)
            chosen.append(ip)
            if len(chosen) == n_bots:
                break
    return np.array(chosen, dtype=np.uint32)


def choose_start_windows(
    windows: pd.DataFrame, n_positions: int, duration: int, seed: int
) -> list[int]:
    """n_positions різних початкових вікон так, щоб атака вміщалася в день."""
    ids = np.sort(windows["window_id"].to_numpy())
    usable = ids[: max(len(ids) - duration + 1, 1)]
    if n_positions > len(usable):
        raise ValueError(f"позицій {n_positions} більше, ніж доступних вікон {len(usable)}")
    rng = np.random.default_rng(seed)
    picked = rng.choice(usable, size=n_positions, replace=False)
    return sorted(int(x) for x in picked)


def packets_per_bot(cfg: InjectionConfig, median_packets: float) -> int:
    """Скільки пакетів дає один бот за вікно: частка медіани фону з урахуванням обмеження."""
    total = max(cfg.n_bots, int(round(cfg.volume_ratio * median_packets)))
    per_bot = max(1, total // cfg.n_bots)
    if cfg.max_packets_per_bot:
        per_bot = min(per_bot, cfg.max_packets_per_bot)
    return per_bot


def position_seed(seed: int, position_index: int) -> int:
    """Seed ботнету для позиції: залежить від обох чисел.

    Проста сума seed + індекс робила б повтори корельованими: seed 0 з позицією 1 і seed 1
    з позицією 0 дали б той самий ботнет.
    """
    return int(np.random.SeedSequence([int(seed), int(position_index)]).generate_state(1)[0])


def _attack_frame(
    cfg: InjectionConfig, wid: int, win_start_ts: float, per_bot: int, bots: np.ndarray
) -> pd.DataFrame:
    """Ребра однієї атаки в одному вікні."""
    victim = np.uint32(cfg.victim)
    return pd.DataFrame(
        {
            "window_id": np.full(len(bots), wid, dtype=np.int32),
            "win_start_ts": np.full(len(bots), win_start_ts, dtype=np.float64),
            "ip_a": np.minimum(bots, victim).astype(np.uint32),
            "ip_b": np.maximum(bots, victim).astype(np.uint32),
            "packets": np.full(len(bots), per_bot, dtype=np.int32),
            "bytes": np.full(len(bots), per_bot * cfg.bytes_per_packet, dtype=np.int64),
        }
    )


def inject(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    start_window: int,
    median_packets: float,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Копії ребер і підсумків вікон із доданою атакою у вікнах [start_window, +duration).

    Підсумки вікон оновлюються разом із ребрами: інакше базові методи за обсягом трафіку
    не побачили б синтетичної атаки взагалі й порівняння зі спектральним методом було б
    фіктивним. Час початку вікна беремо з таблиці вікон, а не з ребер: вікно без фонових
    ребер — звичайна річ у реальному дні.

    Ентропії за адресами джерела й отримувача для зачеплених вікон стають NaN: їх не
    відтворити з симетризованих ребер, і підсовувати замість них фонові значення означало
    б тихо брехати. Базовий метод за ентропією працює з entropy_nodes, яка рахується з
    ребер (див. graph.node_packet_entropy).
    """
    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    bots = bot_ips(cfg.n_bots, cfg.seed, exclude)
    per_bot = packets_per_bot(cfg, median_packets)
    added_bytes = per_bot * cfg.bytes_per_packet

    ts_by_window = windows.set_index("window_id")["win_start_ts"].to_dict()
    out_windows = windows.copy()
    index_by_window = {int(w): i for i, w in enumerate(out_windows["window_id"].tolist())}

    frames = [edges]
    for offset in range(cfg.duration):
        wid = start_window + offset
        if wid not in ts_by_window:
            raise ValueError(f"вікна {wid} немає в таблиці вікон")
        frames.append(_attack_frame(cfg, wid, ts_by_window[wid], per_bot, bots))
        label = out_windows.index[index_by_window[wid]]  # не позиція, а мітка індексу
        out_windows.loc[label, "packets"] += cfg.n_bots * per_bot
        out_windows.loc[label, "bytes"] += cfg.n_bots * added_bytes
        out_windows.loc[label, "entropy_src"] = np.nan
        out_windows.loc[label, "entropy_dst"] = np.nan

    out_edges = pd.concat(frames, ignore_index=True)
    out_edges = out_edges.sort_values(["window_id", "ip_a", "ip_b"], ignore_index=True)

    # n_nodes і n_edges перераховуємо з ребер, а не збільшуємо на n_bots: жертва могла й не
    # бути вершиною цього вікна (у вікні без фону її там не було), і тоді приріст інший
    for offset in range(cfg.duration):
        wid = start_window + offset
        part = out_edges[out_edges["window_id"] == wid]
        label = out_windows.index[index_by_window[wid]]
        out_windows.loc[label, "n_nodes"] = len(set(part["ip_a"]) | set(part["ip_b"]))
        out_windows.loc[label, "n_edges"] = len(part)

    return out_edges, out_windows
