# -*- coding: utf-8 -*-
"""Рисунки для шпаргалки до захисту: сходження множника маршрутів і зірка проти сітки."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "figures")
INK, BLUE, RED, MUTED = "#1a1a1a", "#1f6f8b", "#c1434f", "#5d6b70"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                     "axes.edgecolor": "#c9d6db", "axes.labelcolor": INK,
                     "xtick.color": MUTED, "ytick.color": MUTED})


def adj(n, edges):
    A = np.zeros((n, n))
    for u, v in edges:
        A[u, v] = A[v, u] = 1
    return A


def totals(A, steps):
    x = np.ones(A.shape[0])
    out = [x.sum()]
    for _ in range(steps):
        x = A @ x
        out.append(x.sum())
    return np.array(out)


# ---------------------------------------------- 1. мережа + сходження множника
N1 = ["srv", "pc1", "pc2", "pc3"]
E1 = [(0, 1), (0, 2), (0, 3), (1, 2)]
A1 = adj(4, E1)
lam1 = float(np.max(np.linalg.eigvalsh(A1)))

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.1),
                               gridspec_kw={"width_ratios": [1, 1.35]})

pos = {0: (0.0, 0.0), 1: (-0.85, 0.85), 2: (0.85, 0.85), 3: (0.0, -1.05)}
for u, v in E1:
    ax1.plot([pos[u][0], pos[v][0]], [pos[u][1], pos[v][1]],
             color="#9fb8c0", lw=2.2, zorder=1)
for i, nm in enumerate(N1):
    c = RED if i == 0 else BLUE
    ax1.scatter(*pos[i], s=1500, color=c, zorder=2, edgecolors="white", linewidths=2)
    ax1.text(pos[i][0], pos[i][1], nm, ha="center", va="center",
             color="white", fontsize=10, fontweight="bold", zorder=3)
ax1.set_xlim(-1.5, 1.5); ax1.set_ylim(-1.6, 1.5)
ax1.axis("off")
ax1.set_title("Мережа: 4 машини, 4 зв'язки\nнайбільше сусідів — 3 (srv)",
              fontsize=10.5, color=INK, pad=12)

t = totals(A1, 24)
ratio = t[1:] / t[:-1]
ks = np.arange(1, len(ratio) + 1)
ax2.axhline(lam1, color=RED, lw=1.6, ls="--", zorder=1)
ax2.plot(ks, ratio, "o-", color=BLUE, lw=1.8, ms=5, zorder=2)
ax2.text(len(ratio) * 0.52, lam1 + 0.075, f"λ₁ = {lam1:.6f}",
         color=RED, fontsize=11, fontweight="bold")
ax2.set_xlabel("крок k")
ax2.set_ylabel("у скільки разів більшає\nкількість маршрутів")
ax2.set_title("Множник за крок зупиняється на одному числі", fontsize=10.5,
              color=INK, pad=12)
ax2.set_ylim(1.55, 2.75)
ax2.set_xticks([1, 4, 8, 12, 16, 20, 24])
ax2.grid(axis="y", color="#e4ecee", lw=0.8)
for s in ("top", "right"):
    ax2.spines[s].set_visible(False)

fig.tight_layout()
fig.savefig(os.path.join(OUT, "lambda_converge.png"), dpi=200,
            facecolor="white", bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------- 2. зірка проти сітки
star = adj(5, [(0, 1), (0, 2), (0, 3), (0, 4)])
# щільний блок K(4,4): чотири ліворуч, чотири праворуч, кожен з кожним
# (саме це в поясненні названо «блоком», а не ґратка — у ґратки λ₁ інше)
block_edges = [(l, r) for l in range(4) for r in range(4, 8)]
mesh = adj(8, block_edges)

ts, tm = totals(star, 4), totals(mesh, 4)
ls = float(np.max(np.linalg.eigvalsh(star)))
lm = float(np.max(np.linalg.eigvalsh(mesh)))

fig, ax = plt.subplots(figsize=(9.2, 3.9))
w, ks = 0.36, np.arange(1, 5)
ax.bar(ks - w / 2, ts[1:], w, color=BLUE, label=f"зірка: λ₁ = {ls:.2f}")
ax.bar(ks + w / 2, tm[1:], w, color=RED, label=f"щільний блок 4×4: λ₁ = {lm:.2f}")
for k, (a, b) in enumerate(zip(ts[1:], tm[1:]), 1):
    ax.text(k - w / 2, a * 1.14, f"{int(a)}", ha="center", color=BLUE, fontsize=9.5)
    ax.text(k + w / 2, b * 1.14, f"{int(b)}", ha="center", color=RED, fontsize=9.5)
ax.set_yscale("log")
ax.set_xticks(ks)
ax.set_xlabel("довжина маршруту, кроків")
ax.set_ylabel("кількість маршрутів\n(логарифмічна шкала)")
ax.set_title("У обох найбільше сусідів — 4. Маршрути кажуть різне.",
             fontsize=10.5, color=INK, pad=12)
ax.set_ylim(5, 7000)
ax.legend(frameon=False, loc="upper left", fontsize=9.5)
ax.grid(axis="y", color="#e4ecee", lw=0.8)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "star_vs_mesh.png"), dpi=200,
            facecolor="white", bbox_inches="tight")
plt.close(fig)

print("λ₁ мережі      =", round(lam1, 6))
print("зірка  маршрути=", ts[1:].astype(int), " λ₁ =", round(ls, 4))
print("сітка  маршрути=", tm[1:].astype(int), " λ₁ =", round(lm, 4))
print("створено:", sorted(os.listdir(OUT)))
