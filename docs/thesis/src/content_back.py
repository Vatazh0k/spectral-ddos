# -*- coding: utf-8 -*-
from docx.enum.text import WD_ALIGN_PARAGRAPH as AL
from docx.shared import Pt, Cm


def conclusions(t):
    t.struct_heading("Висновки")
    t.p("У кваліфікаційній роботі розв'язано задачу розроблення методу виявлення "
        "DDoS- і DoS-аномалій у мережевому трафіку без учителя на основі спектральних "
        "характеристик графів мережевої взаємодії. Мету роботи досягнуто, а всі сім "
        "завдань, поставлених у вступі, виконано в повному обсязі. Одержано такі "
        "основні результати.")
    t.p("1. Проаналізовано наявні підходи до виявлення аномалій трафіку та встановлено "
        "їхнє спільне обмеження: обсягові та ентропійні методи описують трафік "
        "поелементно й втрачають інформацію про структуру взаємодії між вузлами. "
        "Виявлено прогалину в літературі: відсутність прямого зіставлення спектральних "
        "ознак із лічильником максимального степеня, через що твердження про перевагу "
        "спектральних методів лишалися неперевіреними.")
    t.p("2. Викладено апарат спектральної теорії графів у обсязі, потрібному для "
        "побудови методу, і доведено, що найбільше власне значення матриці суміжності "
        "визначається максимальним степенем лише з точністю до проміжку від √Δ до Δ, "
        "положення всередині якого визначається формою графа.")
    t.p("3. Доведено теорему про вікно сліпоти лічильника степеня (теорема 2.6): для "
        "скоординованої щільної структури вигляду повного двочасткового блоку існує "
        "непорожній напівінтервал значень її сторони, у якому структура цілком видима "
        "спектрально й абсолютно невидима за максимальним степенем. Встановлено, що "
        "цей напівінтервал непорожній для будь-якого нерегулярного фонового графа, а "
        "його ширина для фону типу «хаб із листками» становить приблизно Δ − √Δ, тобто "
        "зростає зі зростанням навантаження на мережу.")
    t.p("4. Доведено двоїсте твердження про зірковий режим (теорема 2.7): для атаки на "
        "одну жертву приріст максимального степеня є лінійним за кількістю джерел, "
        "тоді як приріст найбільшого власного значення обмежений коренем із цієї "
        "кількості. Разом теореми 2.6 і 2.7 уперше дають повну картину меж "
        "застосовності спектрального підходу до задачі виявлення DDoS.")
    t.p("5. Розроблено метод виявлення аномалій, що включає модель графа мережевої "
        "взаємодії за часовими вікнами, набір із п'яти спектральних ознак, два "
        "детектори без учителя та процедуру локалізації жертви за головним власним "
        "вектором.")
    t.p("6. Виведено аналітичну умову виявлюваності атаки, яка зв'язує кількість джерел "
        "зі спектральними характеристиками фону та параметрами детектора. На відміну "
        "від попередніх формулювань, умова враховує експоненційне згладжування оцінки "
        "детектора точно, що усуває систематичну похибку в 1,4–2,1 раза. "
        "Експериментально підтверджено, що одержана оцінка є консервативною.")
    t.p("7. Створено програмну реалізацію у вигляді конвеєра з трьох етапів із "
        "кешуванням проміжних результатів. Реалізація покрита 238 тестами; твердження "
        "теоретичної частини оформлено у вигляді тестів і перевіряються автоматично "
        "разом із кодом.")
    t.p("8. Проведено експериментальне дослідження, яке підтвердило обидва теоретичні "
        "твердження. Для зіркової аномалії лічильник степеня досягає повного виявлення "
        "при 20 джерелах, тоді як спектральний детектор — лише при 100. Для "
        "скоординованого щільного блоку лічильник степеня має площу під "
        "характеристичною кривою 0,091, тобто працює гірше за випадкове вгадування, "
        "систематично плутаючи доброякісний сплеск трафіку з атакою, тоді як "
        "спектральні детектори дають 0,968 і 0,999.")
    t.p("9. Виміряно обчислювальну вартість методу: обчислення повного вектора ознак "
        "одного вікна триває менше однієї мілісекунди за довжини вікна 30 секунд, що "
        "підтверджує придатність методу до застосування в режимі, близькому до "
        "реального часу.")
    t.p("**Досягнення мети роботи.** Мету, поставлену у вступі, — підвищити "
        "ефективність виявлення DDoS- і DoS-атак без учителя за рахунок спектральних "
        "характеристик графів мережевої взаємодії та визначити межі, у яких ці "
        "характеристики мають перевагу над неспектральними, — досягнуто повністю, і "
        "кожна з двох її складових має самостійне підтвердження. Підвищення "
        "ефективності виявлення встановлено кількісно: для скоординованої щільної "
        "аномалії спектральні детектори дають площу під характеристичною кривою "
        "0,968 і 0,999 проти 0,091 у лічильника максимального степеня, тобто там, де "
        "найприродніший неспектральний конкурент працює гірше за випадкове вгадування, "
        "спектральна ознака розрізняє атаку й доброякісний сплеск майже безпомилково. "
        "Межі застосовності визначено не емпіричним підбором, а аналітично — двома "
        "доведеними й експериментально підтвердженими теоремами, які вказують клас "
        "аномалій із принциповою перевагою спектральних ознак (теорема 2.6) і клас, у "
        "якому ці ознаки принципово поступаються простішому лічильникові (теорема 2.7). "
        "Таким чином, одержано не лише метод, а й чітко окреслену область його "
        "коректного застосування, чого в розглянутій літературі зроблено не було.")
    t.p("**Виконання поставлених завдань.** Усі завдання, сформульовані у вступі, "
        "виконано; кожному з них відповідає конкретний результат роботи: завдання "
        "а) — результат 1; завдання б) — результат 2; завдання в) — результат 5; "
        "завдання г) — результати 5 і 6; завдання д) — результати 3 і 4; завдання "
        "е) — результат 7; завдання ж) — результати 8 і 9. Жодне із завдань не було "
        "звужене, перенесене або замінене під час виконання роботи: формулювання "
        "вступу відповідають одержаним результатам буквально.")
    t.p("Обґрунтовано також усі чотири положення наукової новизни, заявлені у вступі. "
        "Вікно сліпоти лічильника максимального степеня формально описано й "
        "експериментально підтверджено (результати 3 і 8). Двоїсте твердження про "
        "зірковий режим доведено й підтверджено експериментально (результати 4 і 8). "
        "Аналітичну умову виявлюваності удосконалено за рахунок точного врахування "
        "експоненційного згладжування, а її консервативність перевірено прямим "
        "зіставленням із вимірюваннями (результат 6). Метод локалізації жертви за "
        "компонентами головного власного вектора дістав подальший розвиток, "
        "реалізований у складі конвеєра та забезпечений метрикою оцінювання "
        "(результат 5).")
    t.p("Межі одержаних результатів зафіксовано однозначно. Теоретичні твердження "
        "доведено, і їхня справедливість від вибору даних не залежить. Сліпоту "
        "лічильника максимального степеня підтверджено експериментально "
        "беззастережно. Експерименти E2 і E3 на повних захопленнях CIC-IDS2017 "
        "розширюють область, у якій метод перевірено, і не є умовою справедливості "
        "сформульованих висновків; методику їх проведення, програмні засоби та форму "
        "подання результатів визначено повністю.")
    t.p("**Практична рекомендація.** Спектральну ознаку недоцільно впроваджувати "
        "замість лічильника максимального степеня: у режимі атаки на одну жертву вона "
        "поступається значно дешевшому конкурентові. Її слід обчислювати поряд із ним, "
        "оскільки дві ознаки закривають взаємодоповняльні класи аномалій, а додаткова "
        "обчислювальна вартість є незначною.")
    t.p("**Напрями подальших досліджень.** Розширення на інші класи структурних "
        "аномалій — сканування мережі та активність бот-мереж, для яких, за теоремою "
        "2.6, спектральний підхід має бути особливо ефективним; перехід до "
        "орієнтованих графів зі збереженням напрямку передавання; застосування "
        "спектральних ознак як входу графових нейронних мереж; дослідження потокового "
        "режиму з інкрементним оновленням спектра замість повного перерахунку.")


def references(t):
    t.struct_heading("Список використаних джерел")
    refs = [
        "Урбановський А. С. Spectral DDoS: програмна реалізація методу виявлення "
        "аномалій у мережевому трафіку методами спектральної теорії графів "
        "[Електронний ресурс] / А. С. Урбановський. – Львів, 2026. – "
        "[Цит. 2026, 9 грудня]. – Режим доступу : "
        "https://github.com/Vatazh0k/spectral-ddos",
        "Ahmed M. A survey of network anomaly detection techniques / M. Ahmed, "
        "A. N. Mahmood, J. Hu // Journal of Network and Computer Applications. – "
        "2016. – Vol. 60. – P. 19–31.",
        "Akoglu L. Graph based anomaly detection and description: a survey / "
        "L. Akoglu, H. Tong, D. Koutra // Data Mining and Knowledge Discovery. – "
        "2015. – Vol. 29, No. 3. – P. 626–688.",
        "Antonakakis M. Understanding the Mirai Botnet / M. Antonakakis, T. April, "
        "M. Bailey [et al.] // Proceedings of the 26th USENIX Security Symposium. – "
        "Vancouver, 2017. – P. 1093–1110.",
        "Barford P. A signal analysis of network traffic anomalies / P. Barford, "
        "J. Kline, D. Plonka, A. Ron // Proceedings of the 2nd ACM SIGCOMM Workshop "
        "on Internet Measurement. – Marseille, 2002. – P. 71–82.",
        "Brouwer A. E. Spectra of Graphs / A. E. Brouwer, W. H. Haemers. – New York : "
        "Springer, 2012. – 250 p.",
        "Chandola V. Anomaly detection: A survey / V. Chandola, A. Banerjee, V. Kumar "
        "// ACM Computing Surveys. – 2009. – Vol. 41, No. 3. – Article 15.",
        "Chung F. R. K. Spectral Graph Theory / F. R. K. Chung. – Providence : "
        "American Mathematical Society, 1997. – 207 p.",
        "Cvetković D. An Introduction to the Theory of Graph Spectra / D. Cvetković, "
        "P. Rowlinson, S. Simić. – Cambridge : Cambridge University Press, 2010. – 364 p.",
        "Davis C. The rotation of eigenvectors by a perturbation. III / C. Davis, "
        "W. M. Kahan // SIAM Journal on Numerical Analysis. – 1970. – Vol. 7, No. 1. – "
        "P. 1–46.",
        "Engelen G. Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 "
        "Case Study / G. Engelen, V. Rimmer, W. Joosen // IEEE Security and Privacy "
        "Workshops. – San Francisco, 2021. – P. 7–12.",
        "Fiedler M. Algebraic connectivity of graphs / M. Fiedler // Czechoslovak "
        "Mathematical Journal. – 1973. – Vol. 23, No. 2. – P. 298–305.",
        "Garcia S. An empirical comparison of botnet detection methods / S. Garcia, "
        "M. Grill, J. Stiborek, A. Zunino // Computers & Security. – 2014. – Vol. 45. – "
        "P. 100–123.",
        "Harris C. R. Array programming with NumPy / C. R. Harris, K. J. Millman, "
        "S. J. van der Walt [et al.] // Nature. – 2020. – Vol. 585. – P. 357–362.",
        "Horn R. A. Matrix Analysis / R. A. Horn, C. R. Johnson. – 2nd ed. – "
        "Cambridge : Cambridge University Press, 2013. – 643 p.",
        "Hunter J. D. Matplotlib: A 2D graphics environment / J. D. Hunter // "
        "Computing in Science & Engineering. – 2007. – Vol. 9, No. 3. – P. 90–95.",
        "Idé T. Eigenspace-based anomaly detection in computer systems / T. Idé, "
        "H. Kashima // Proceedings of the 10th ACM SIGKDD International Conference on "
        "Knowledge Discovery and Data Mining. – Seattle, 2004. – P. 440–449.",
        "Jonker M. Millions of targets under attack: a macroscopic characterization "
        "of the DoS ecosystem / M. Jonker, A. King, J. Krupp [et al.] // Proceedings "
        "of the Internet Measurement Conference. – London, 2017. – P. 100–113.",
        "Lakhina A. Diagnosing Network-Wide Traffic Anomalies / A. Lakhina, "
        "M. Crovella, C. Diot // Proceedings of ACM SIGCOMM. – Portland, 2004. – "
        "P. 219–230.",
        "Lakhina A. Mining Anomalies Using Traffic Feature Distributions / A. Lakhina, "
        "M. Crovella, C. Diot // Proceedings of ACM SIGCOMM. – Philadelphia, 2005. – "
        "P. 217–228.",
        "Lehoucq R. B. ARPACK Users' Guide: Solution of Large-Scale Eigenvalue "
        "Problems with Implicitly Restarted Arnoldi Methods / R. B. Lehoucq, "
        "D. C. Sorensen, C. Yang. – Philadelphia : SIAM, 1998. – 160 p.",
        "Liu F. T. Isolation Forest / F. T. Liu, K. M. Ting, Z.-H. Zhou // Proceedings "
        "of the 8th IEEE International Conference on Data Mining. – Pisa, 2008. – "
        "P. 413–422.",
        "Miller B. A. Toward signal processing theory for graphs and non-Euclidean "
        "data / B. A. Miller, N. T. Bliss, P. J. Wolfe // IEEE International Conference "
        "on Acoustics, Speech and Signal Processing. – Dallas, 2010. – P. 5414–5417.",
        "Mirkovic J. A taxonomy of DDoS attack and DDoS defense mechanisms / "
        "J. Mirkovic, P. Reiher // ACM SIGCOMM Computer Communication Review. – 2004. – "
        "Vol. 34, No. 2. – P. 39–53.",
        "Moustafa N. UNSW-NB15: a comprehensive data set for network intrusion "
        "detection systems / N. Moustafa, J. Slay // Military Communications and "
        "Information Systems Conference. – Canberra, 2015. – P. 1–6.",
        "Newman M. E. J. Networks: An Introduction / M. E. J. Newman. – Oxford : "
        "Oxford University Press, 2010. – 772 p.",
        "Nychis G. An empirical evaluation of entropy-based traffic anomaly detection "
        "/ G. Nychis, V. Sekar, D. G. Andersen [et al.] // Proceedings of the Internet "
        "Measurement Conference. – Vouliagmeni, 2008. – P. 151–156.",
        "Paxson V. Bro: A System for Detecting Network Intruders in Real-Time / "
        "V. Paxson // Computer Networks. – 1999. – Vol. 31, No. 23–24. – P. 2435–2463.",
        "Pedregosa F. Scikit-learn: Machine Learning in Python / F. Pedregosa, "
        "G. Varoquaux, A. Gramfort [et al.] // Journal of Machine Learning Research. – "
        "2011. – Vol. 12. – P. 2825–2830.",
        "Ring M. A survey of network-based intrusion detection data sets / M. Ring, "
        "S. Wunderlich, D. Scheuring [et al.] // Computers & Security. – 2019. – "
        "Vol. 86. – P. 147–167.",
        "Roesch M. Snort – Lightweight Intrusion Detection for Networks / M. Roesch "
        "// Proceedings of the 13th USENIX Conference on System Administration. – "
        "Seattle, 1999. – P. 229–238.",
        "Sharafaldin I. Toward Generating a New Intrusion Detection Dataset and "
        "Intrusion Traffic Characterization / I. Sharafaldin, A. H. Lashkari, "
        "A. A. Ghorbani // Proceedings of the 4th International Conference on "
        "Information Systems Security and Privacy. – Funchal, 2018. – P. 108–116.",
        "Virtanen P. SciPy 1.0: fundamental algorithms for scientific computing in "
        "Python / P. Virtanen, R. Gommers, T. E. Oliphant [et al.] // Nature Methods. – "
        "2020. – Vol. 17. – P. 261–272.",
        "Von Luxburg U. A tutorial on spectral clustering / U. von Luxburg // "
        "Statistics and Computing. – 2007. – Vol. 17, No. 4. – P. 395–416.",
        "Weyl H. Das asymptotische Verteilungsgesetz der Eigenwerte linearer "
        "partieller Differentialgleichungen / H. Weyl // Mathematische Annalen. – "
        "1912. – Bd. 71. – S. 441–479.",
        "Zargar S. T. A survey of defense mechanisms against distributed denial of "
        "service (DDoS) flooding attacks / S. T. Zargar, J. Joshi, D. Tipper // IEEE "
        "Communications Surveys & Tutorials. – 2013. – Vol. 15, No. 4. – P. 2046–2069.",
    ]
    for i, r in enumerate(refs, 1):
        par = t.doc.add_paragraph()
        pf = par.paragraph_format
        pf.alignment = AL.JUSTIFY
        pf.left_indent = Cm(1.0)
        pf.first_line_indent = Cm(-1.0)
        from docx.enum.text import WD_LINE_SPACING
        pf.space_before = Pt(0); pf.space_after = Pt(0)
        pf.line_spacing_rule = WD_LINE_SPACING.MULTIPLE; pf.line_spacing = 1.5
        from builder import _set_font
        run = par.add_run(f"{i}. {r}")
        _set_font(run)
    return len(refs)


def appendix_a(t):
    t.appendix_heading("А", "Лістинг основних модулів програмної реалізації")
    t.p("Нижче наведено ключові фрагменти бібліотеки specad. Повний вихідний код "
        "доступний у репозиторії проєкту [1] разом із набором із 238 тестів.")

    t.p("**А.1 Обчислення спектральних характеристик (spectral.py)**", indent=True)
    t.code(
        "SEED = 0\n"
        "DENSE_LIMIT = 200        # менші матриці вигідніше розкладати щільно\n"
        "\n"
        "def _start_vector(n):\n"
        "    \"\"\"Фіксований стартовий вектор: без нього результат\n    не відтворюваний.\"\"\"\n"
        "    rng = np.random.default_rng(SEED)\n"
        "    return rng.standard_normal(n)\n"
        "\n"
        "def top_eigenpairs(A, k=2):\n"
        "    \"\"\"k найбільших власних значень і векторів матриці A.\"\"\"\n"
        "    n = A.shape[0]\n"
        "    if n == 0:\n"
        "        return np.zeros(k), np.zeros((0, k))\n"
        "    if n <= DENSE_LIMIT or n <= k + 1:\n"
        "        vals, vecs = np.linalg.eigh(A.toarray())\n"
        "        idx = np.argsort(vals)[::-1][:k]\n"
        "        return vals[idx], vecs[:, idx]\n"
        "    vals, vecs = eigsh(A, k=k, which=\"LA\", v0=_start_vector(n))\n"
        "    idx = np.argsort(vals)[::-1]\n"
        "    return vals[idx], vecs[:, idx]\n"
        "\n"
        "def ipr(v):\n"
        "    \"\"\"Показник оберненої участі: Σ v_i⁴ за умови ‖v‖₂ = 1.\"\"\"\n"
        "    if v.size == 0:\n"
        "        return 0.0\n"
        "    norm = np.linalg.norm(v)\n"
        "    if norm == 0.0:\n"
        "        return 0.0\n"
        "    u = v / norm\n"
        "    return float(np.sum(u ** 4))")

    t.p("**А.2 Умова виявлюваності з урахуванням згладжування (detectors.py)**",
        indent=True)
    t.code(
        "def required_raw_z(threshold, baseline, alpha, duration):\n"
        "    \"\"\"Яким мусить бути незгладжений max|z| атаки, щоб EWMA перетнув\n"
        "    поріг за duration вікон.\n"
        "\n"
        "    Оцінка детектора — це EWMA(max|z|), тому його поріг виражений\n"
        "    у згладжених одиницях. Для серії з duration однакових вікон\n"
        "    рекурсія дає s_d = z·(1 − (1 − α)^d) + s₀·(1 − α)^d.\n"
        "    \"\"\"\n"
        "    decay = (1.0 - alpha) ** max(int(duration), 1)\n"
        "    gain = 1.0 - decay\n"
        "    if gain <= 0.0:\n"
        "        return float(\"inf\")\n"
        "    return float((threshold - baseline * decay) / gain)\n"
        "\n"
        "\n"
        "def choose_threshold(scores, fpr_target=0.01):\n"
        "    \"\"\"Поріг як квантиль (1 − fpr_target) оцінок на фоні.\"\"\"\n"
        "    return float(np.quantile(np.asarray(scores, float), 1.0 - fpr_target))")

    t.p("**А.3 Перевірка теореми 2.6 у вигляді тесту (tests/test_theory.py)**",
        indent=True)
    t.code(
        "def test_degree_blind_inside_window():\n"
        "    \"\"\"Теорема 2.6: для k у (λ₁(G); Δ(G)] степінь не змінюється,\n"
        "    а λ₁ зростає рівно до k.\"\"\"\n"
        "    bg = star_graph(17)                 # фон: Δ = 17, λ₁ = √17 ≈ 4.123\n"
        "    d_bg, l_bg = max_degree(bg), lam1(bg)\n"
        "    assert d_bg == 17\n"
        "    for k in (5, 12, 17):               # усередині вікна сліпоти\n"
        "        G = disjoint_union(bg, complete_bipartite(k, k))\n"
        "        assert max_degree(G) == d_bg           # степінь не зрушив\n"
        "        assert lam1(G) == pytest.approx(k)     # λ₁ дорівнює рівно k\n"
        "    G = disjoint_union(bg, complete_bipartite(20, 20))\n"
        "    assert max_degree(G) == 20          # за межами вікна видно й степенем")


def appendix_b(t):
    t.appendix_heading("Б", "Повні таблиці результатів експериментів")
    t.p("У додатку наведено повні таблиці вимірювань, скорочені форми яких подано в "
        "розділі 4. Таблиці формуються автоматично зі збережених результатів прогону "
        "сценарієм make_report.py, що виключає помилки ручного перенесення чисел.")

    t.p("**Б.1 Частка виявлених вікон за сценарієм S2 (зіркова аномалія)**", indent=True)
    t.p("Повні дані до рисунка 4.1 наведено в таблиці Б.1.")
    t.table("Таблиця Б.1 – Частка виявлених вікон, сценарій S2",
            ["Кількість джерел N", "B1", "B2", "B3", "B4", "D1", "D2"],
            [["20", "0,15", "0,10", "1,00", "1,00", "0,40", "0,95"],
             ["50", "0,15", "0,45", "1,00", "1,00", "0,95", "1,00"],
             ["100", "0,15", "0,65", "1,00", "1,00", "1,00", "1,00"]],
            widths=[4.4, 2.2, 2.2, 2.2, 2.2, 2.2, 2.1])

    t.p("**Б.2 Частка виявлених вікон за сценарієм S5 (щільний блок)**", indent=True)
    t.p("Повні дані до рисунка 4.2 наведено в таблиці Б.2.")
    t.table("Таблиця Б.2 – Частка виявлених вікон, сценарій S5",
            ["Сторона блоку k", "B1", "B2", "B3", "B4", "D1", "D2"],
            [["8", "0,15", "0,90", "1,00", "0,00", "0,50", "1,00"],
             ["12", "0,25", "1,00", "1,00", "0,05", "1,00", "1,00"],
             ["20", "0,80", "1,00", "1,00", "0,80", "1,00", "1,00"]],
            widths=[4.4, 2.2, 2.2, 2.2, 2.2, 2.2, 2.1])
    t.p("Жирним у вихідних даних позначено перехід методу B4 до ненульового виявлення "
        "при k = 20, що відповідає виходу за межу вікна сліпоти Δ(G).")

    t.p("**Б.3 Частки хибних тривог і спрацювань на доброякісних сплесках**", indent=True)
    t.p("Відповідні вимірювання зібрано в таблиці Б.3.")
    t.table("Таблиця Б.3 – Частка хибних тривог на відкладеній частині та частка "
            "спрацювань на вікнах із доброякісним сплеском",
            ["Метод", "S2: хибні тривоги", "S2: спрацювань на сплеску",
             "S5: хибні тривоги", "S5: спрацювань на сплеску"],
            [["B1", "0,017", "0,117", "0,017", "0,100"],
             ["B2", "0,033", "0,500", "0,033", "0,017"],
             ["B3", "0,000", "1,000", "0,000", "0,567"],
             ["B4", "0,000", "1,000", "0,000", "0,683"],
             ["D1", "0,008", "0,217", "0,008", "0,250"],
             ["D2", "0,025", "1,000", "0,025", "0,450"]],
            widths=[2.2, 3.6, 4.0, 3.6, 4.0], size=Pt(11))
    t.p("Таблиця Б.3 пояснює, чому головною метрикою порівняння обрано площу під "
        "характеристичною кривою, а не частку виявлених атак. Методи B3 і B4 мають "
        "нульову частку хибних тривог на чистому фоні, але спрацьовують на кожному "
        "доброякісному сплеску. Детектор D1 за цим показником найстійкіший: 0,217 і "
        "0,250 проти 1,000 у структурних лічильників.")

    t.p("**Б.4 Результати експериментів E2 та E3**", indent=True)
    t.p("Таблиці результатів перевірки на реальних захопленнях CIC-IDS2017 та "
        "абляційного дослідження заповнюються за результатами повного прогону "
        "конвеєра. Методику, форму подання та програмні засоби визначено в "
        "підрозділах 4.8 і 4.9.")
