# Plan Architektury Systemu Hybrydowego: IoT-HybridGuard

Dokument definiuje architekturę hybrydowego systemu detekcji anomalii dla środowisk IoT, łączącego **1 mechanizm z projektu `part1` (Heurystyka)** oraz **1 mechanizm z projektu `part2` (Probabilistyczny model konformalny KNN-CAD)**.

---

## 1. Cel i uzasadnienie synergii (`part1` + `part2`)

System pełni rolę lekkiego, strumieniowego detektora intruzów (NIDS) dla bramek brzegowych IoT (**Edge IoT**), gdzie zasoby CPU/RAM są ograniczone, a ruch sieciowy bywa skrajnie niezbalansowany (np. botnet Mirai generujący >99% skanowania portów).

| Komponent | Pochodzenie | Rola w systemie | Co rozwiązuje w hybrydzie? |
| :--- | :--- | :--- | :--- |
| **Warstwa 1: Filtr Heurystyczny ($O(1)$)** | **`part1`** (PortScan 97,48% Acc + poprawione reguły DDoS i C&C) | Pierwsza linia obrony (*Fast Path*) – natychmiastowe wycinanie masowych, znanych wektorów ataku. | Odciąża Warstwę 2 z ~95–99% masowego ruchu (`PortScan`/`DDoS`), wielokrotnie przyspieszając system i chroniąc okno referencyjne przed *model poisoning*. |
| **Warstwa 2: KNN-CAD (Conformal $p$-value)** | **`part2`** (F1 = 0,9992, spójność we wszystkich językach, ale tylko 23 tys. flow/s w C++) | Druga linia obrony (*Deep Path*) – probabilistyczna detekcja złożonych i nieznanych ataków (*zero-day*, C&C, `Attack`). | Wykrywa subtelne anomalie pominięte przez sztywne reguły z matematyczną gwarancją poziomu błędów ($\epsilon = 0{,}05$), operując wyłącznie na małym, oczyszczonym podzbiorze ruchu. |

**Kluczowe zasady projektowe:**
1. **Przetwarzanie czysto strumieniowe:** odczyt logów linia po linii bez ładowania całych gigabajtów do RAM (redukcja narzutu pamięciowego z 1–5 GB w `part2` do kilkudziesięciu MB).
2. **Architektura kaskadowa (*Early-Exit Cascade*):** próbki zaklasyfikowane w Warstwie 1 jako `MALICIOUS_CERTAIN` kończą przetwarzanie natychmiast, bez kosztownego wyszukiwania $k$-najbliższych sąsiadów w Warstwie 2.
3. **Kalibracja na czystym ruchu `Benign`:** skaler (`StandardScaler`) oraz początkowe okno referencyjne $W$ dla KNN-CAD budowane są offline wyłącznie na czystym ruchu `Benign` (brak wycieku danych i brak zatrucia modelu).
4. **Gotowość do eksperymentów ablacyjnych:** jeden plik wykonywalny z flagą `--mode` (`heuristic`, `knncad`, `cascade`, `weighted`) w dwóch implementacjach (**C++20** oraz referencyjny **Python**).

---

## 2. Diagram przepływu danych

```mermaid
flowchart TD
    IN["Strumień wejściowy<br/>IoT-23 conn.log.labeled (Zeek)"] --> FE["Moduł 1: Stream Ingestor & Feature Extractor<br/>(parsowanie per-flow + okno 15s per IP + StandardScaler)"]

    FE --> T1{"Moduł 2: Warstwa 1 – Heurystyka O(1) [part1]<br/>H1: PortScan | H2: DDoS | H3: C&C Beaconing"}

    T1 -- "MALICIOUS_CERTAIN<br/>(Early-Exit: PortScan / silny DDoS)" --> FUS["Moduł 4: Decision & Alerting Engine<br/>(alert, macierz pomyłek, statystyki)"]
    T1 -- "SUSPICIOUS<br/>(C&C / słabszy DDoS)" --> T2["Moduł 3: Warstwa 2 – KNN-CAD [part2]<br/>Odległość do k=3 sąsiadów w oknie W<br/>Predykcja konformalna -> p-value"]
    T1 -- "PASS<br/>(brak dopasowania reguł)" --> T2

    T2 --> DEC{"Test istotności p-value<br/>PASS: p_t < 0.05 (Score > 0.95)<br/>SUSPICIOUS: p_t < 0.10 (Score > 0.90)"}
    DEC -- "Anomalia<br/>(Zero-day / C&C / Attack)" --> FUS
    DEC -- "Ruch prawidłowy<br/>(Benign)" --> OK["Akceptacja przepływu<br/>(Benign)"]

    MON["Moduł 5: ResourceMonitor & Telemetry [part2]<br/>(Latency p50/p95/p99, Throughput, RAM RSS, CPU%, Offload Ratio)"] -. "Próbkowanie w tle" .-> T1
    MON -. "Próbkowanie w tle" .-> T2
```

---

## 3. Analizowane dane i inżynieria cech (Moduł 1)

### 3.1. Wybrane scenariusze zbioru IoT-23
Dane wejściowe to chronologicznie posortowane strumienie logów Zeek (`conn.log.labeled`) przygotowane przez [preprocess.py](file:///c:/Users/qwedr/Desktop/biot/iot-hybrid-ids/python/preprocess.py):
- **`CTU-IoT-Malware-Capture-34-1`** (23 145 przepływów): `DDoS` (14 394), `C&C` (6 706), `Benign` (1 923), `PortScan` (122) – weryfikacja reguł DDoS/C&C i detekcji Warstwy 2.
- **`CTU-IoT-Malware-Capture-1-1`** (1 008 748 przepływów): zbalansowany ruch `Benign` (469 275) + `PortScan` (539 465) + `C&C` (8) – budowa czystego okna referencyjnego i ocena False Positives.
- **`CTU-IoT-Malware-Capture-48-1`** (3 394 338 przepływów): pełny scenariusz Mirai z `part2` (`PartOfAHorizontalPortScan` 99,76%, `Attack` 2 752, `C&C-*` 1 733, `Benign` 3 734) – główny benchmark wydajnościowy (100% nietknięty w kalibracji).

### 3.2. Wektor 34 cech (ujednolicony per-flow + okno przesuwne 15 s)
Dla każdego przepływu stanowy ekstraktor (z buforem czasowym $W_{\text{time}} = 15\text{ s}$ per źródłowy adres IP `id.orig_h`) wyznacza w locie **34 cechy**:

| Grupa cech (liczba) | Cechy | Rola w systemie |
| :--- | :--- | :--- |
| **Metryki przepływu (8)** | `duration`, `orig_bytes`, `resp_bytes`, `missed_bytes`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes` | Podstawowe wolumeny i czas trwania połączenia. |
| **Cechy asymetrii (2)** | `bytes_ratio = (orig_bytes+1)/(resp_bytes+1)`<br>`pkts_ratio = (orig_pkts+1)/(resp_pkts+1)` | Wykrywanie jednokierunkowego zalewania (DDoS) i skanów bez odpowiedzi. |
| **Okno przesuwne 15 s per IP (4)** | `win_flow_count`, `win_unique_dst_ports`, `win_unique_dst_ips`, `win_s0_rej_ratio` | Rozróżnienie skanowania wertykalnego, horyzontalnego i floodingu (zastępuje 5-minutowe okna z `part1`). |
| **Cechy czasowe IP (2)** | `ip_evol_iat` (odstęp od poprzedniego przepływu z IP)<br>`ip_iat_std` (odchylenie std. interwałów do tego samego celu) | Niskie `ip_evol_iat` wykrywa flooding; niskie `ip_iat_std` wykrywa okresowy **C&C Beaconing**. |
| **Flagi usług IoT (7)** | `is_mqtt`, `is_http`, `is_https`, `is_dns`, `is_ssh`, `is_telnet`, `is_dhcp` | Kontekst protokołów warstwy aplikacji IoT (z `part2`). |
| **One-Hot protokołu i stanu TCP (11)** | `proto_{tcp,udp,icmp}` (3)<br>`state_{SF,S0,REJ,RSTO,RSTR,RSTOS0,S1,OTH}` (8) | Eliminacja surowych adresów IP i `uid` z przestrzeni metrycznej KNN-CAD. |

### 3.3. Transformacja i skalowanie (kluczowe dla odległości euklidesowych w KNN-CAD)
Cechy ciągłe i licznikowe (indeksy `0..15`) poddawane są transformacji $\log(1 + \max(0, x))$, a następnie wszystkie 34 cechy są standaryzowane przez `StandardScaler` (`models/scaler.json`) dopasowany **wyłącznie na czystym ruchu `Benign`** (`train_benign_features.csv`).

---

## 4. Warstwa 1: Metoda Heurystyczna z `part1` – Fast Path (Moduł 2)

Deterministyczny silnik reguł dziedzinowych o złożoności czasowej $O(1)$ i zerowej alokacji pamięci w trakcie detekcji. Progi są konfigurowalne w [heuristics.json](file:///c:/Users/qwedr/Desktop/biot/iot-hybrid-ids/configs/heuristics.json).

1. **H1 – Skanowanie portów (Vertical & Horizontal PortScan):**
   - Rozwinięcie najlepszej reguły z `part1` (97,48% Acc) o skanowanie horyzontalne z `part2`:
   - `conn_state` $\in$ `{S0, REJ, RSTR, RSTOS0}` $\land$ `orig_bytes < 100` $\land$ `resp_bytes == 0` $\land$ (`win_unique_dst_ports >= 5` $\lor$ `win_unique_dst_ips >= 5` $\lor$ (`win_flow_count >= 3` $\land$ `win_s0_rej_ratio >= 0.8`)).
   - Wynik: **`MALICIOUS_CERTAIN`** (*Early-Exit* – pomija Warstwę 2).

2. **H2 – DDoS / Flooding (poprawka Recall = 0,008 z `part1`):**
   - *Wariant silny (`MALICIOUS_CERTAIN`):* `win_flow_count >= 50` w oknie 15 s $\land$ (`pkts_ratio >= 5.0` $\lor$ `resp_pkts == 0`).
   - *Wariant umiarkowany (`SUSPICIOUS`):* (`orig_bytes > 5000` $\land$ `resp_bytes == 0`) $\lor$ (`win_flow_count >= 15` $\land$ `ip_evol_iat < 0.05`).

3. **H3 – C&C Beaconing (poprawka FP = 825 z `part1`):**
   - `win_flow_count >= 4` $\land$ `orig_bytes < 1000` $\land$ `0 <= ip_iat_std < 1.5` $\land$ `!is_dns` $\land$ `!is_dhcp`.
   - Wynik: **`SUSPICIOUS`** – kierowane do weryfikacji probabilistycznej w Warstwie 2 z zaostrzonym progiem istotności $\epsilon_{\text{susp}} = 0{,}10$ (zamiast blokowania w ciemno, co eliminuje fałszywe alarmy).

---

## 5. Warstwa 2: Metoda Probabilistyczna z `part2` – KNN-CAD (Moduł 3)

Warstwa 2 realizuje algorytm **KNN-CAD** (*K-Nearest Neighbors Conformal Anomaly Detection*) przeniesiony z `part2` i dostosowany do pracy jako lekki silnik inferencyjny w kaskadzie hybrydowej.

### 5.1. Formalizm matematyczny
Dla znormalizowanego wektora cech $\mathbf{x}_t \in \mathbb{R}^{34}$ (który otrzymał w Warstwie 1 status `PASS` lub `SUSPICIOUS`):

1. **Miara odmienności (*Non-Conformity Measure*, NCM):**  
   Obliczana jest suma odległości euklidesowych do $k = 3$ najbliższych sąsiadów w kalibracyjnym oknie referencyjnym $\mathcal{R} = \{\mathbf{r}_1, \dots, \mathbf{r}_W\}$ (zawierającym $W = 500$ reprezentatywnych, czystych próbek `Benign` wybranych stratyfikowanie / przez k-means++ z `train_benign_features.csv`):
   $$\alpha_t = \sum_{j=1}^{k} \left\| \mathbf{x}_t - \text{NN}_j(\mathbf{x}_t; \mathcal{R}) \right\|_2$$
2. **Kalibracja konformalna ($p$-value):**  
   Każdy punkt referencyjny $\mathbf{r}_i \in \mathcal{R}$ ma prekomputowaną miarę odmienności $\alpha_i^{\text{ref}}$ (posortowaną rosnąco w fazie inicjalizacji). Wartość konformalna $p_t \in [0, 1]$ wyznaczana jest w czasie $O(\log W)$ przez wyszukiwanie binarne (`std::lower_bound`):
   $$p_t = \frac{\left|\{ i \in \{1, \dots, W\} : \alpha_i^{\text{ref}} \ge \alpha_t \}\right| + 1}{W + 1}$$
3. **Wskaźnik anomalii i decyzja:**
   $$\text{Score}_{\text{KNN-CAD}}(\mathbf{x}_t) = 1 - p_t \in [0, 1]$$
   - Dla statusu `PASS` z Warstwy 1: anomalia, gdy $p_t < \epsilon_{\text{pass}} = 0{,}05$ ($\text{Score} > 0{,}95$).
   - Dla statusu `SUSPICIOUS` z Warstwy 1: anomalia, gdy $p_t < \epsilon_{\text{susp}} = 0{,}10$ ($\text{Score} > 0{,}90$).

### 5.2. Dlaczego hybryda rozwiązuje kluczowe wady samodzielnego KNN-CAD z `part2`?
- **Złożoność obliczeniowa:** pojedyncze zapytanie KNN-CAD kosztuje $O(W \cdot d)$ ($500 \times 34 = 17\,000$ operacji zmiennoprzecinkowych — w C++ ok. 5–15 $\mu\text{s}$ z wektoryzacją SIMD). Gdy Warstwa 1 ($<0{,}1\;\mu\text{s}$) odetnie 95–99% ruchu `PortScan`/`DDoS`, efektywny koszt na przepływ spada **ponad 20–50 razy**!
- **Brak zatrucia okna referencyjnego (*anti-poisoning*):** okno $\mathcal{R}$ zawiera wyłącznie czyste wzorce `Benign` (w trybie statycznym `adaptive_update=false` jest całkowicie odporne na 99,76% atak Mirai; opcjonalny tryb adaptacyjny dopuszcza aktualizację wyłącznie dla próbek o wysokim $p_t > 0{,}5$ zaakceptowanych przez obie warstwy).

---

## 6. Tryby pracy i badania ablacyjne (Moduł 4 i 5)

Aplikacja wspiera 4 tryby pracy (`--mode`) do pełnej analizy wydajnościowej i jakościowej w referacie:

| Tryb (`--mode`) | Przepływ przetwarzania | Cel w eksperymentach |
| :--- | :--- | :--- |
| `heuristic` | Tylko Warstwa 1 (`part1`). | Górna granica przepustowości; wykazanie braków na nieznanych atakach (`Attack`, złożone `C&C`). |
| `knncad` | Tylko Warstwa 2 (`part2`, każdy przepływ do KNN-CAD). | Punkt odniesienia jakości i wydajności z `part2` (powolne przetwarzanie całego strumienia). |
| `cascade` *(główny)* | **Hybryda kaskadowa (`part1` $\rightarrow$ `part2`):** *Early-Exit* dla `MALICIOUS_CERTAIN`, zaostrzone $\epsilon_{\text{susp}}$ dla `SUSPICIOUS`. | Główny system – udowodnienie wielokrotnego wzrostu przepustowości przy zachowaniu wysokiej miary F1. |
| `weighted` | **Hybryda równoległa (ważona):** obie warstwy oceniają każdy przepływ, $S = 0{,}4 \cdot s_H + 0{,}6 \cdot (1 - p_t)$. | Porównanie kosztu wydajnościowego braku *Early-Exit*. |

**Metryki zbierane przez `ResourceMonitor` (Moduł 5, przeniesiony z `part2`):**
- **Jakościowe:** Accuracy, Precision, Recall, F1 (kl. 1), Macro F1, Weighted F1, ROC AUC, PR AUC, macierze pomyłek (całościowe i rozbite na `detailed_label`).
- **Wydajnościowe:** Throughput `[flows/s]`, Latency per-flow (`p50`, `p95`, `p99` w $\mu\text{s}$), Peak/Avg RAM (`RSS` w MB), Avg/Peak CPU (`%`), oraz **Tier-1 Offload Ratio** (`%` przepływów rozstrzygniętych w Warstwie 1 bez wywołania KNN-CAD).

---

## 7. Stos technologiczny i struktura repozytorium

- **Kalibracja i analiza offline (`python/`):** Python 3.12 (`numpy`, `pandas`, `scikit-learn`, `matplotlib`) – preprocessing, budowa `scaler.json` i czystego okna referencyjnego `knncad_ref.json`, referencyjna implementacja hybrydy, generowanie wykresów do `referat.tex`.
- **Silnik produkcyjny (`cpp/`):** C++20 (CMake + STL, zero ciężkich zależności zewnętrznych), natywny `ResourceMonitor`, wektoryzowane obliczanie odległości KNN-CAD.
- **Symulacja Edge IoT (`docker/`):** `Dockerfile` z limitami `--cpus="1.0" --memory="512m"`.

```text
iot-hybrid-ids/
├── ARCHITECTURE.md               # Ten dokument
├── configs/
│   └── heuristics.json           # Progi Warstwy 1 (part1), parametry KNN-CAD (part2) i fuzji
├── data/                         # Ignorowane przez Git (surowe i przetworzone logi IoT-23)
├── models/
│   ├── scaler.json               # Parametry StandardScaler (z czystego ruchu Benign)
│   └── knncad_ref.json           # Okno referencyjne W=500 próbek Benign + posortowane alpha_ref
├── python/
│   ├── download_data.py          # Pobieranie 3 scenariuszy IoT-23
│   ├── preprocess.py             # Strumieniowe czyszczenie i generowanie train/val
│   ├── calibrate_knncad.py       # Budowa scaler.json i knncad_ref.json + walidacja
│   ├── hybrid_runner.py          # Referencyjna implementacja systemu w Pythonie
│   └── evaluate_plots.py         # Generator wykresów i tabel LaTeX
├── cpp/
│   ├── CMakeLists.txt
│   ├── include/
│   │   ├── flow_record.hpp
│   │   ├── feature_extractor.hpp
│   │   ├── heuristic_filter.hpp  # Warstwa 1 (part1)
│   │   ├── knncad_detector.hpp   # Warstwa 2 (part2)
│   │   ├── hybrid_pipeline.hpp
│   │   └── resource_monitor.hpp  # Benchmarking (part2)
│   └── src/
│       └── main.cpp              # CLI: --mode [heuristic|knncad|cascade|weighted]
├── docker/
│   └── Dockerfile.edge           # Symulacja bramki brzegowej IoT
└── results/                      # Raporty CSV/JSON z benchmarków
```
