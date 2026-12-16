# -*- coding: utf-8 -*-
"""Рисунки для найпростішого пояснення. Без формул і без позначень у підписах."""
import os, sys
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = "/Users/antonurbanovskiy/Desktop/University/spectral-ddos"
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "docs/thesis/src"))

OUT = os.path.join(ROOT, "docs/simple/figures")
BLUE, RED, GREY = "#1f6f8b", "#c1434f", "#9fb8c0"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11,
                     "figure.dpi": 200, "text.color": "#1a1a1a"})


def draw(ax, A, pos, ns=26, lw=0.35, colors=None):
    n = A.shape[0]
    for i in range(n):
        for j in range(i + 1, n):
            if A[i, j]:
                ax.plot([pos[i, 0], pos[j, 0]], [pos[i, 1], pos[j, 1]],
                        color=GREY, lw=lw, zorder=1)
    c = colors if colors is not None else BLUE
    ax.scatter(pos[:, 0], pos[:, 1], s=ns, c=c, zorder=2,
               edgecolors="white", linewidths=0.4)
    ax.set_aspect("equal"); ax.axis("off")


def circle(n, r=1.0, phase=np.pi / 2):
    a = np.linspace(0, 2 * np.pi, n, endpoint=False) + phase
    return np.c_[r * np.cos(a), r * np.sin(a)]


# ============================================= 1. три стани справжнього вікна
def three_states():
    import pyarrow.parquet as pq
    import pandas as pd
    from specad.graph import build_adjacency, max_degree

    df = pq.read_table(os.path.join(ROOT, "data/edges/demo_w30.parquet")).to_pandas()
    w = df[df.window_id == 42]
    rows = list(zip(w.ip_a.tolist(), w.ip_b.tolist(), w.packets.tolist()))

    def build(rs):
        e = pd.DataFrame(rs, columns=["ip_a", "ip_b", "packets"])
        A, _ = build_adjacency(e, weight="bin")
        return A.toarray(), max_degree(A)

    def layout(A):
        n = A.shape[0]
        deg = A.sum(axis=1)
        order = np.argsort(-deg)
        pos = np.zeros((n, 2))
        hub = order[:3]
        pos[hub] = np.array([[0, 0.35], [-0.55, -0.3], [0.55, -0.3]])[:len(hub)]
        pos[order[3:]] = circle(len(order[3:]), 1.25)
        return pos

    victim = max(set([r[0] for r in rows] + [r[1] for r in rows]),
                 key=lambda ip: sum(1 for r in rows if ip in (r[0], r[1])))
    ddos = rows + [(3323068416 + i, victim, 2) for i in range(60)]
    blk = rows + [(3323102720 + s, 3405803776 + t, 3)
                  for s in range(10) for t in range(10)]

    panels = [("Звичайний день", rows),
              ("Напад на один сервер", ddos),
              ("Змова групи машин", blk)]
    f, axes = plt.subplots(1, 3, figsize=(11.5, 4.0))
    degs = []
    for ax, (title, rs) in zip(axes, panels):
        A, d = build(rs)
        degs.append(d)
        draw(ax, A, layout(A), ns=48, lw=0.6)
        ax.set_title(title, fontsize=11.5, pad=12)
    f.tight_layout()
    f.savefig(os.path.join(OUT, "three_states.png"), bbox_inches="tight")
    plt.close(f)
    return degs


# ============================================= 2. дві форми нападу, схематично
def two_shapes():
    f, axes = plt.subplots(1, 2, figsize=(10.5, 4.4))

    # зірка: 1 жертва + 12 нападників
    n = 12
    A = np.zeros((n + 1, n + 1)); A[0, 1:] = A[1:, 0] = 1
    pos = np.vstack([[0, 0], circle(n, 1.15)])
    col = [RED] + [BLUE] * n
    draw(axes[0], A, pos, ns=180, lw=1.0, colors=col)
    axes[0].set_title("Напад «зірка»\n12 машин б'ють в один сервер",
                      fontsize=11.5, pad=14)
    axes[0].text(0, -1.62, "у сервера раптом 12 співрозмовників —\n"
                           "це видно будь-якому лічильнику",
                 ha="center", fontsize=9.5, color="#5d6b70")

    # блок 4 на 4
    k = 4
    B = np.zeros((2 * k, 2 * k)); B[:k, k:] = B[k:, :k] = 1
    left = np.c_[np.full(k, -0.75), np.linspace(1.0, -1.0, k)]
    right = np.c_[np.full(k, 0.75), np.linspace(1.0, -1.0, k)]
    posb = np.vstack([left, right])
    draw(axes[1], B, posb, ns=180, lw=1.0, colors=[RED] * (2 * k))
    axes[1].set_title("Напад «змова»\n4 машини говорять з 4 машинами",
                      fontsize=11.5, pad=14)
    axes[1].text(0, -1.62, "у кожної лише 4 співрозмовники —\n"
                           "жодна не перевищує звичної норми",
                 ha="center", fontsize=9.5, color="#5d6b70")
    for ax in axes:
        ax.set_ylim(-2.1, 1.5)
    f.tight_layout()
    f.savefig(os.path.join(OUT, "two_shapes.png"), bbox_inches="tight")
    plt.close(f)


# ============================================= 3. хто розрізняє, а хто ні
def who_sees():
    f, ax = plt.subplots(figsize=(9.6, 3.4))
    names = ["Рахувати,\nскільки трафіку", "Рахувати, у кого\nнайбільше\nспіврозмовників",
             "Наш спосіб"]
    vals = [0.757, 0.091, 0.999]
    cols = [GREY, RED, BLUE]
    bars = ax.bar(names, vals, color=cols, width=0.55)
    ax.axhline(0.5, color="#5d6b70", lw=1.2, ls="--")
    ax.text(2.46, 0.52, "монетка", fontsize=9.5, color="#5d6b70", ha="right")
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.03, f"{v:.3f}".replace(".", ","),
                ha="center", fontsize=11, fontweight="bold",
                color=b.get_facecolor())
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("наскільки добре відрізняє\nзмову від напливу покупців")
    ax.set_yticks([0, 0.5, 1.0])
    ax.set_yticklabels(["ніколи", "як монетка", "завжди"])
    ax.grid(axis="y", color="#e4ecee", lw=0.8)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.spines["left"].set_color("#c9d6db"); ax.spines["bottom"].set_color("#c9d6db")
    f.tight_layout()
    f.savefig(os.path.join(OUT, "who_sees.png"), bbox_inches="tight")
    plt.close(f)


if __name__ == "__main__":
    d = three_states()
    print("максимум співрозмовників у трьох станах:", d)
    two_shapes()
    who_sees()
    print("створено:", sorted(os.listdir(OUT)))
