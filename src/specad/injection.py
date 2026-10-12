"""Синтетична інжекція DDoS на рівні агрегатів ребер вікна.

Інжекція працює не з пакетами, а з уже агрегованими ребрами: для моделі графа це
еквівалентно, але значно простіше й швидше. Сценарії S1–S5 описані в специфікації,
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


SURGE_CLIENT_NET = ip_to_int("172.16.0.0")
SURGE_CLIENT_SIZE = 1 << 16
"""Адреси доброякісних клієнтів: 172.16.0.0/16, окремо від діапазону ботів."""


@dataclass(frozen=True)
class SurgeConfig:
    """Доброякісний спалах трафіку: багато клієнтів до багатьох серверів, без хаба."""

    n_clients: int
    n_servers: int
    packets_per_client: int = 3
    bytes_per_packet: int = 500
    seed: int = 0


def surge_frame(
    cfg: SurgeConfig, wid: int, win_start_ts: float, clients: np.ndarray, servers: np.ndarray
) -> pd.DataFrame:
    """Ребра спалаху: кожен клієнт до одного з серверів, по колу.

    Розподіл по серверах рівномірний, тому жодна вершина не стає хабом: спалах додає
    стільки ж вершин і ребер, як атака тієї самої сили, але без концентрації. Саме цю
    різницю й мусять розрізняти спектральні ознаки, на відміну від лічильників обсягу.
    """
    targets = servers[np.arange(len(clients)) % len(servers)]
    a = np.minimum(clients, targets).astype(np.uint32)
    b = np.maximum(clients, targets).astype(np.uint32)
    return pd.DataFrame(
        {
            "window_id": np.full(len(clients), wid, dtype=np.int32),
            "win_start_ts": np.full(len(clients), win_start_ts, dtype=np.float64),
            "ip_a": a,
            "ip_b": b,
            "packets": np.full(len(clients), cfg.packets_per_client, dtype=np.int32),
            "bytes": np.full(
                len(clients), cfg.packets_per_client * cfg.bytes_per_packet, dtype=np.int64
            ),
        }
    )


def surge_addresses(
    cfg: SurgeConfig, exclude: set[int], targets: np.ndarray | None = None
) -> tuple[np.ndarray, np.ndarray]:
    """Адреси клієнтів спалаху й серверів, на які він розподіляється.

    targets задає наявні сервери фону: справжній наплив клієнтів іде саме на них, і лише
    тоді спалах підіймає степінь наявної вершини. Без targets сервери беруться з того ж
    діапазону, що й клієнти, і спалах утворює ліс роз'єднаних зірок — такий спалах не
    збуджує жодної концентраційної ознаки, тож як контроль він надто слабкий.

    З targets серверами стають перші cfg.n_servers цілей (або всі, якщо їх менше: у
    малому фоні просто немає стільки вузлів), а клієнти беруться з 172.16.0.0/16 в обхід
    і exclude, і самих цілей.
    """
    if targets is not None:
        servers = np.asarray(targets, dtype=np.uint32)[: cfg.n_servers]
        if len(servers) == 0:
            raise ValueError("список цілей спалаху порожній: спалаху нікуди йти")
        exclude = exclude | {int(ip) for ip in servers}
        needed = cfg.n_clients
    else:
        servers = None
        needed = cfg.n_clients + cfg.n_servers
    in_range = sum(1 for ip in exclude if SURGE_CLIENT_NET <= ip < SURGE_CLIENT_NET + SURGE_CLIENT_SIZE)
    if needed > SURGE_CLIENT_SIZE - in_range:
        raise ValueError(
            f"потрібно {needed} адрес спалаху, а діапазон 172.16.0.0/16 дає лише "
            f"{SURGE_CLIENT_SIZE - in_range} вільних"
        )
    rng = np.random.default_rng(cfg.seed)
    picked: list[int] = []
    seen: set[int] = set()
    while len(picked) < needed:
        batch = SURGE_CLIENT_NET + rng.integers(
            0, SURGE_CLIENT_SIZE, size=max(needed - len(picked), 16)
        )
        for ip in batch.tolist():
            if ip in seen or ip in exclude:
                continue
            seen.add(ip)
            picked.append(ip)
            if len(picked) == needed:
                break
    addresses = np.array(picked, dtype=np.uint32)
    if servers is not None:
        return addresses, servers
    return addresses[: cfg.n_clients], addresses[cfg.n_clients :]


BLOCK_TARGET_NET = ip_to_int("203.0.113.0")
BLOCK_TARGET_SIZE = 1 << 8
"""Цілі блоку: 203.0.113.0/24 (TEST-NET-3), окремо від ботів і клієнтів спалаху."""


@dataclass(frozen=True)
class BlockConfig:
    """Скоординована структура: n_sources джерел до n_targets цілей, усі з усіма.

    Степінь кожної вершини дорівнює протилежній стороні блоку, а λ₁ повного двочасткового
    графа K(s,t) становить √(s·t). Тому при s = t = k степінь лишається k, а λ₁ теж k —
    і якщо k менший за фоновий максимальний степінь, лічильник степеня блок не бачить,
    тоді як фоновий λ₁ (≈√Δ для хаба з листками) блок помічає.
    """

    n_sources: int
    n_targets: int
    packets_per_edge: int = 2
    bytes_per_packet: int = 500
    seed: int = 0


def block_addresses(cfg: BlockConfig, exclude: set[int]) -> tuple[np.ndarray, np.ndarray]:
    """Адреси джерел (із діапазону ботів) і цілей (із 203.0.113.0/24).

    exclude стосується обох сторін: адреса фону не стає ні джерелом, ні ціллю блоку.
    """
    if cfg.n_targets > BLOCK_TARGET_SIZE:
        raise ValueError(
            f"цілей {cfg.n_targets} більше, ніж діапазон 203.0.113.0/24 ({BLOCK_TARGET_SIZE})"
        )
    sources = bot_ips(cfg.n_sources, cfg.seed, exclude)
    rng = np.random.default_rng(cfg.seed + 1)
    free = [
        BLOCK_TARGET_NET + int(offset)
        for offset in rng.permutation(BLOCK_TARGET_SIZE)
        if BLOCK_TARGET_NET + int(offset) not in exclude
    ]
    if len(free) < cfg.n_targets:
        raise ValueError(
            f"потрібно {cfg.n_targets} цілей, а діапазон 203.0.113.0/24 дає лише {len(free)} вільних"
        )
    targets = np.array(free[: cfg.n_targets], dtype=np.uint32)
    return sources, targets


def block_frame(
    cfg: BlockConfig, wid: int, win_start_ts: float, sources: np.ndarray, targets: np.ndarray
) -> pd.DataFrame:
    """Ребра блоку: кожне джерело з кожною ціллю."""
    left = np.repeat(sources, len(targets))
    right = np.tile(targets, len(sources))
    return pd.DataFrame(
        {
            "window_id": np.full(left.size, wid, dtype=np.int32),
            "win_start_ts": np.full(left.size, win_start_ts, dtype=np.float64),
            "ip_a": np.minimum(left, right).astype(np.uint32),
            "ip_b": np.maximum(left, right).astype(np.uint32),
            "packets": np.full(left.size, cfg.packets_per_edge, dtype=np.int32),
            "bytes": np.full(
                left.size, cfg.packets_per_edge * cfg.bytes_per_packet, dtype=np.int64
            ),
        }
    )


def inject(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    start_window: int,
    median_packets: float,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Одна атака в одній позиції: зручна обгортка над тим самим кроком, що й у inject_many.

    Робочий шлях — pipeline.inject_many; ця функція лишається для тестів і ручних перевірок,
    але йде через ту саму логіку (pipeline.apply_attacks), щоб вони не могли розійтися.
    cfg.seed тут — уже готовий seed ботнету позиції: inject_many для позиції i дає
    position_seed(cfg.seed, i), і саме його сюди й передають, щоб відтворити i-ту позицію.
    """
    from .pipeline import apply_attacks

    out_edges, out_windows, _ = apply_attacks(
        edges, windows, [(cfg, int(start_window))], median_packets
    )
    return out_edges, out_windows
