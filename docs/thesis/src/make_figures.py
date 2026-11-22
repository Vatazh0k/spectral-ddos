"""Рисунки для тексту магістерської роботи. Без вбудованих заголовків:
підпис іде під рисунком у тексті згідно з методичними вимогами."""
import sys, numpy as np, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import pandas as pd

sys.path.insert(0, "/Users/antonurbanovskiy/Desktop/University/spectral-ddos/src")
from specad.spectral import top_eigenvalues, principal_eigenpair
from specad.graph import build_adjacency, max_degree

OUT = "/Users/antonurbanovskiy/Desktop/University/spectral-ddos/docs/thesis/figures/"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 11,
    "axes.edgecolor": "#444444", "axes.labelcolor": "#111111",
    "text.color": "#111111", "xtick.color": "#444444", "ytick.color": "#444444",
    "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 200,
})
BLUE, RED, GREY, GREEN = "#1f6f8b", "#d1495b", "#8d99ae", "#2a9d8f"

import scipy.sparse as sp
def lam1(A):
    return float(top_eigenvalues(sp.csr_matrix(np.asarray(A, float)), k=1)[0])

def star(n):
    A = np.zeros((n + 1, n + 1)); A[0, 1:] = 1; A[1:, 0] = 1; return A

def kkk(k):
    A = np.zeros((2 * k, 2 * k)); A[:k, k:] = 1; A[k:, :k] = 1; return A

def block_diag(*mats):
    n = sum(m.shape[0] for m in mats); A = np.zeros((n, n)); o = 0
    for m in mats:
        s = m.shape[0]; A[o:o + s, o:o + s] = m; o += s
    return A

def circle(n, r=1.0, phase=np.pi / 2):
    a = np.linspace(0, 2 * np.pi, n, endpoint=False) + phase
    return np.c_[r * np.cos(a), r * np.sin(a)]

def draw(ax, A, pos, node_c=None, ns=70, ec=GREY, lw=0.7):
    n = A.shape[0]
    for i in range(n):
        for j in range(i + 1, n):
            if A[i, j]:
                ax.plot(*zip(pos[i], pos[j]), color=ec, lw=lw, zorder=1)
    c = node_c if node_c is not None else [BLUE] * n
    ax.scatter(pos[:, 0], pos[:, 1], s=ns, c=c, zorder=2, edgecolors="white", linewidths=0.8)
    ax.set_aspect("equal"); ax.axis("off")

# ---------- Рисунок 2.1: зірка проти щільного блоку ----------
def fig_2_1():
    f, (a1, a2) = plt.subplots(1, 2, figsize=(9, 4.2))
    n = 16; A = star(n); pos = np.vstack([[0, 0], circle(n, 1.0)])
    draw(a1, A, pos, node_c=[RED] + [BLUE] * n, ns=90)
    a1.set_title(f"Зірка K(1,{n}):  Δ = {n},  λ₁ = {lam1(A):.2f}", fontsize=11, pad=12)
    k = 6; B = kkk(k)
    pos2 = np.array([[-0.8, y] for y in np.linspace(-1, 1, k)] +
                    [[0.8, y] for y in np.linspace(-1, 1, k)])
    draw(a2, B, pos2, ns=90)
    a2.set_title(f"Блок K({k},{k}):  Δ = {k},  λ₁ = {lam1(B):.2f}", fontsize=11, pad=12)
    f.tight_layout(); f.savefig(OUT + "fig_2_1.png", bbox_inches="tight"); plt.close(f)

# ---------- Рисунок 2.2: вікно сліпоти ----------
def fig_2_2():
    bg = star(17); d_bg, l_bg = 17, lam1(bg)
    ks = np.arange(2, 26)
    lam, deg = [], []
    for k in ks:
        G = block_diag(bg, kkk(int(k)))
        lam.append(lam1(G)); deg.append(max(d_bg, int(k)))
    f, ax = plt.subplots(figsize=(8, 4.4))
    ax.axvspan(l_bg, d_bg, color="#ffd166", alpha=0.35, zorder=0,
               label=f"вікно сліпоти ({l_bg:.2f}; {d_bg}]")
    ax.plot(ks, deg, "o-", color=RED, lw=2, ms=4, label="максимальний степінь Δ")
    ax.plot(ks, lam, "s-", color=BLUE, lw=2, ms=4, label="найбільше власне значення λ₁")
    ax.axhline(l_bg, color=BLUE, ls=":", lw=1.2)
    ax.axhline(d_bg, color=RED, ls=":", lw=1.2)
    ax.set_xlabel("сторона блоку k"); ax.set_ylabel("значення ознаки")
    ax.legend(frameon=False, loc="upper left", fontsize=10)
    ax.set_xlim(2, 25)
    f.tight_layout(); f.savefig(OUT + "fig_2_2.png", bbox_inches="tight"); plt.close(f)

# ---------- Рисунок 2.3: зірковий режим ----------
def fig_2_3():
    bg = star(17); d_bg, l_bg = 17, lam1(bg)
    Ns = np.array([5, 10, 20, 50, 100, 200, 500, 1000])
    dd, dl = [], []
    for N in Ns:
        A = np.zeros((18 + N, 18 + N)); A[:18, :18] = bg
        A[0, 18:] = 1; A[18:, 0] = 1
        dd.append(max((17 + N), d_bg) - d_bg); dl.append(lam1(A) - l_bg)
    f, ax = plt.subplots(figsize=(8, 4.4))
    ax.plot(Ns, dd, "o-", color=RED, lw=2, ms=5, label="приріст Δ (лінійний за N)")
    ax.plot(Ns, dl, "s-", color=BLUE, lw=2, ms=5, label="приріст λ₁")
    ax.plot(Ns, np.sqrt(Ns), "--", color=GREY, lw=1.5, label="межа √N (нерівність Вейля)")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("кількість джерел атаки N"); ax.set_ylabel("приріст ознаки")
    ax.legend(frameon=False, loc="upper left", fontsize=10)
    f.tight_layout(); f.savefig(OUT + "fig_2_3.png", bbox_inches="tight"); plt.close(f)

# ---------- Рисунок 3.1: схема конвеєра ----------
def fig_3_1():
    f, ax = plt.subplots(figsize=(9.2, 3.6)); ax.axis("off")
    ax.set_xlim(0, 10); ax.set_ylim(0, 3.4)
    boxes = [
        (0.1, "PCAP\nзахоплення трафіку", "#e9ecef"),
        (2.1, "Етап 1\nагрегати ребер\nза вікнами", "#cfe3ea"),
        (4.1, "Етап 2\nспектральні\nознаки вікна", "#cfe3ea"),
        (6.1, "Етап 3\nдетектори,\nметрики", "#cfe3ea"),
        (8.1, "Тривога\n+ жертва", "#f6d4d8"),
    ]
    for x, t, c in boxes:
        ax.add_patch(FancyBboxPatch((x, 1.15), 1.75, 1.15, boxstyle="round,pad=0.06",
                                    fc=c, ec="#666666", lw=0.9))
        ax.text(x + 0.875, 1.72, t, ha="center", va="center", fontsize=10)
    for x in (1.9, 3.9, 5.9, 7.9):
        ax.add_patch(FancyArrowPatch((x, 1.72), (x + 0.2, 1.72), arrowstyle="-|>",
                                     mutation_scale=13, color="#444444", lw=1.2))
    for x, t in [(2.1, "parquet:\nip_a, ip_b, packets"), (4.1, "parquet:\nλ₁, gap, IPR, λ₂"),
                 (6.1, "csv + рисунки")]:
        ax.text(x + 0.875, 0.78, t, ha="center", va="top", fontsize=8.5, color="#555555")
    f.tight_layout(); f.savefig(OUT + "fig_3_1.png", bbox_inches="tight"); plt.close(f)

# ---------- Рисунок 3.2: вікно реального трафіку в трьох станах ----------
def fig_3_2():
    import pyarrow.parquet as pq
    df = pq.read_table("/Users/antonurbanovskiy/Desktop/University/spectral-ddos/"
                       "data/edges/demo_w30.parquet").to_pandas()
    w = df[df.window_id == 42]
    rows = list(zip(w.ip_a.tolist(), w.ip_b.tolist(), w.packets.tolist()))

    def stats(rows):
        import pandas as pd
        e = pd.DataFrame(rows, columns=["ip_a", "ip_b", "packets"])
        A, idx = build_adjacency(e, weight="bin")
        return A, idx, lam1(A.toarray()), max_degree(A)

    def layout(A):
        n = A.shape[0]
        deg = np.asarray(A.sum(axis=1)).ravel()
        order = np.argsort(-deg)
        pos = np.zeros((n, 2))
        hub = order[:3]
        pos[hub] = np.array([[0, 0.35], [-0.55, -0.3], [0.55, -0.3]])[:len(hub)]
        rest = order[3:]
        pos[rest] = circle(len(rest), 1.25)
        return pos

    panels = []
    A, idx, l, d = stats(rows); panels.append(("звичайне вікно", A, l, d, None))

    bots = [(3232238130 + 0, 3232238130, 2)]
    victim = max(set([r[0] for r in rows] + [r[1] for r in rows]),
                 key=lambda ip: sum(1 for r in rows if ip in (r[0], r[1])))
    base = 3323068416
    ddos = rows + [(base + i, victim, 2) for i in range(60)]
    A2, i2, l2, d2 = stats(ddos); panels.append(("те саме вікно під час DDoS", A2, l2, d2, victim))

    b2 = 3323102720; t2 = 3405803776
    blk = rows + [(b2 + s, t2 + t, 3) for s in range(10) for t in range(10)]
    A3, i3, l3, d3 = stats(blk); panels.append(("те саме вікно зі скоординованим блоком", A3, l3, d3, None))

    f, axes = plt.subplots(1, 3, figsize=(11.5, 4.2))
    for ax, (title, A, l, d, vic) in zip(axes, panels):
        Ad = A.toarray(); pos = layout(A)
        draw(ax, Ad, pos, ns=26, lw=0.35)
        ax.set_title(f"{title}\nΔ = {d},  λ₁ = {l:.2f}", fontsize=10, pad=10)
    f.tight_layout(); f.savefig(OUT + "fig_3_2.png", bbox_inches="tight"); plt.close(f)
    return [(p[0], p[3], p[2]) for p in panels]

# ---------- Рисунки розділу 4 ----------
E1 = pd.read_csv("/Users/antonurbanovskiy/Desktop/University/spectral-ddos/results/demo/E1_w30.csv")
E4 = pd.read_csv("/Users/antonurbanovskiy/Desktop/University/spectral-ddos/results/demo/E4_w30.csv")
STYLE = {"D1": (BLUE, "o-"), "D2": ("#5e548e", "^-"), "B1": ("#adb5bd", "s--"),
         "B2": ("#8d99ae", "d--"), "B3": ("#e9a178", "v--"), "B4": (RED, "P-")}
NAME = {"D1": "D1 — спектральний (z-score + EWMA)", "D2": "D2 — спектральний (Isolation Forest)",
        "B1": "B1 — обсяг", "B2": "B2 — ентропія", "B3": "B3 — структурні лічильники",
        "B4": "B4 — максимальний степінь"}

def recall_fig(scen, xlabel, fname):
    d = E1[E1.scenario == scen]
    g = d.groupby(["detector", "n_bots"]).recall.mean().reset_index()
    f, ax = plt.subplots(figsize=(8, 4.6))
    for det in ["B1", "B2", "B3", "B4", "D2", "D1"]:
        s = g[g.detector == det].sort_values("n_bots")
        if s.empty: continue
        c, m = STYLE[det]
        ax.plot(s.n_bots, s.recall, m, color=c, lw=2.2 if det in ("D1", "B4") else 1.4,
                ms=6 if det in ("D1", "B4") else 4, label=NAME[det],
                alpha=1.0 if det in ("D1", "B4") else 0.65)
    ax.set_xlabel(xlabel); ax.set_ylabel("recall (частка виявлених вікон)")
    ax.set_ylim(-0.05, 1.08); ax.legend(frameon=False, fontsize=9, loc="lower right")
    f.tight_layout(); f.savefig(OUT + fname, bbox_inches="tight"); plt.close(f)

def fig_4_3():
    g = E1.groupby(["scenario", "detector"]).auc_attack_vs_surge.mean().reset_index()
    dets = ["B1", "B2", "B3", "B4", "D2", "D1"]
    f, ax = plt.subplots(figsize=(8.4, 4.4))
    x = np.arange(len(dets)); w = 0.38
    for i, (scen, lab, col) in enumerate([("S2", "S2 — атака-зірка на одну жертву", GREY),
                                          ("S5", "S5 — скоординований щільний блок", BLUE)]):
        vals = [g[(g.scenario == scen) & (g.detector == d)].auc_attack_vs_surge.mean() for d in dets]
        ax.bar(x + (i - 0.5) * w, vals, w, label=lab, color=col,
               edgecolor="white", linewidth=0.8)
    ax.axhline(0.5, color=RED, ls="--", lw=1.2)
    ax.text(len(dets) - 0.45, 0.52, "випадкове вгадування", color=RED, fontsize=8.5, ha="right")
    ax.set_xticks(x); ax.set_xticklabels(dets)
    ax.set_ylabel("AUC: атака проти доброякісного сплеску"); ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, fontsize=9.5, loc="upper left")
    f.tight_layout(); f.savefig(OUT + "fig_4_3.png", bbox_inches="tight"); plt.close(f)

def fig_4_4():
    ms = E4.seconds * 1000
    f, (a1, a2) = plt.subplots(1, 2, figsize=(9.5, 3.8))
    a1.hist(ms, bins=30, color=BLUE, edgecolor="white", linewidth=0.5)
    a1.set_xlabel("час обчислення ознак вікна, мс"); a1.set_ylabel("кількість вікон")
    a2.scatter(E4.n_edges, ms, s=12, color=BLUE, alpha=0.45, edgecolors="none")
    a2.set_xlabel("кількість ребер у вікні"); a2.set_ylabel("час, мс")
    f.tight_layout(); f.savefig(OUT + "fig_4_4.png", bbox_inches="tight"); plt.close(f)

if __name__ == "__main__":
    fig_2_1(); print("2.1 ok")
    fig_2_2(); print("2.2 ok")
    fig_2_3(); print("2.3 ok")
    fig_3_1(); print("3.1 ok")
    s = fig_3_2(); print("3.2 ok", s)
    recall_fig("S2", "кількість джерел атаки N", "fig_4_1.png"); print("4.1 ok")
    recall_fig("S5", "сторона блоку k", "fig_4_2.png"); print("4.2 ok")
    fig_4_3(); print("4.3 ok")
    fig_4_4(); print("4.4 ok")
