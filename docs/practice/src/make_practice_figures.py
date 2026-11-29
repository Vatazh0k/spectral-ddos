"""Рисунки для звіту з практики: структура даних і архітектура системи."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = "/Users/antonurbanovskiy/Desktop/University/spectral-ddos/docs/practice/figures/"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "figure.dpi": 200})
BLUE, GREY, RED, SAND = "#1f6f8b", "#8d99ae", "#d1495b", "#e9c46a"


def entity(ax, x, y, w, title, rows, fc="#cfe3ea"):
    h = 0.42 + 0.3 * len(rows)
    ax.add_patch(FancyBboxPatch((x, y - h), w, h, boxstyle="round,pad=0.04",
                                fc="white", ec="#55707c", lw=1.0))
    ax.add_patch(FancyBboxPatch((x, y - 0.42), w, 0.42, boxstyle="round,pad=0.04",
                                fc=fc, ec="#55707c", lw=1.0))
    ax.text(x + w / 2, y - 0.21, title, ha="center", va="center",
            fontsize=10, fontweight="bold")
    for i, r in enumerate(rows):
        ax.text(x + 0.12, y - 0.60 - 0.3 * i, r, ha="left", va="center", fontsize=8.6)
    return h


def arrow(ax, p, q, text=None):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=12,
                                 color="#444444", lw=1.1,
                                 connectionstyle="arc3,rad=0"))
    if text:
        ax.text((p[0] + q[0]) / 2, (p[1] + q[1]) / 2 + 0.12, text,
                ha="center", va="bottom", fontsize=8.2, color="#555555")


def fig_data_schema():
    """Ланцюг таблиць зліва направо; допоміжні таблиці — нижнім рядом,
    щоб стрілки не перетинали блоки."""
    f, ax = plt.subplots(figsize=(10.0, 5.8)); ax.axis("off")
    ax.set_xlim(0, 10); ax.set_ylim(0, 6.1)
    entity(ax, 0.1, 5.9, 2.6, "Захоплення PCAP",
           ["мітка часу", "IP джерела", "IP отримувача", "протокол", "довжина пакета"],
           fc="#e9ecef")
    entity(ax, 3.3, 5.9, 2.9, "Агрегати ребер вікна",
           ["window_id", "win_start_ts", "ip_a, ip_b", "packets", "bytes"])
    entity(ax, 7.0, 5.9, 2.9, "Ознаки вікна",
           ["window_id", "lambda1_bin, lambda1_w", "gap_bin, ipr_v1", "lambda2_lsym",
            "n_nodes, n_edges, max_degree", "victim_top1, victim_top3", "label, excluded"])
    entity(ax, 3.3, 2.7, 2.9, "Підсумок вікна",
           ["window_id", "packets, bytes", "n_nodes, n_edges",
            "entropy_src, entropy_dst", "late_packets"])
    entity(ax, 7.0, 2.7, 2.9, "Розмітка атак",
           ["день захоплення", "інтервал атаки", "IP жертви", "клас атаки"], fc="#f6d4d8")
    arrow(ax, (2.75, 5.0), (3.25, 5.0), "етап 1")
    arrow(ax, (6.3, 5.0), (6.95, 5.0), "етап 2")
    arrow(ax, (8.45, 2.75), (8.45, 3.33))
    arrow(ax, (6.3, 1.9), (7.35, 3.33))
    ax.text(5.0, 0.3, "спільний window_id зв'язує всі таблиці між собою",
            ha="center", fontsize=9, color="#555555", style="italic")
    f.tight_layout(); f.savefig(OUT + "fig_data.png", bbox_inches="tight"); plt.close(f)


def fig_architecture():
    f, ax = plt.subplots(figsize=(9.6, 5.6)); ax.axis("off")
    ax.set_xlim(0, 10); ax.set_ylim(0, 6.0)

    def box(x, y, w, h, title, lines, fc):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06",
                                    fc=fc, ec="#5a5a5a", lw=1.0))
        ax.text(x + w / 2, y + h - 0.26, title, ha="center", va="center",
                fontsize=10, fontweight="bold")
        for i, ln in enumerate(lines):
            ax.text(x + 0.16, y + h - 0.62 - 0.28 * i, ln, ha="left",
                    va="center", fontsize=8.6)

    box(0.1, 3.4, 3.0, 2.3, "Етап 1 — читання",
        ["io_pcap.py", "  потокове читання PCAP", "windowing.py",
         "  агрегація у вікна"], "#dbe9ef")
    box(3.5, 3.4, 3.0, 2.3, "Етап 2 — ознаки",
        ["graph.py", "  матриця суміжності", "spectral.py", "  λ₁, λ₂, IPR",
         "features.py"], "#dbe9ef")
    box(6.9, 3.4, 3.0, 2.3, "Етап 3 — виявлення",
        ["detectors.py", "  D1, D2, B1–B4", "evaluate.py", "  метрики, локалізація",
         "experiments.py"], "#dbe9ef")
    box(0.1, 1.5, 4.6, 1.5, "Допоміжні модулі",
        ["injection.py — сценарії S1–S5", "labels.py — розмітка CIC-IDS2017",
         "pipeline.py — збірка таблиці ознак"], "#f0ead6")
    box(5.1, 1.5, 4.8, 1.5, "Сценарії командного рядка",
        ["extract_edges.py · compute_features.py", "run_experiments.py · make_report.py",
         "check_timezone.py"], "#f0ead6")
    box(0.1, 0.15, 9.8, 1.0, "Перевірка",
        ["tests/ — 238 модульних та інтеграційних тестів; теореми оформлено як тести"],
        "#e6efe6")
    for x in (3.15, 6.55):
        ax.add_patch(FancyArrowPatch((x, 4.55), (x + 0.3, 4.55), arrowstyle="-|>",
                                     mutation_scale=13, color="#444444", lw=1.3))
    f.tight_layout(); f.savefig(OUT + "fig_arch.png", bbox_inches="tight"); plt.close(f)


if __name__ == "__main__":
    fig_data_schema(); print("структура даних ok")
    fig_architecture(); print("архітектура ok")
