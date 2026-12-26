# Architektura systemu IoT-HybridGuard

Dokument opisuje architekturę hybrydowego systemu detekcji anomalii sieciowych dla środowisk IoT, łączącego deterministyczny filtr heurystyczny w Warstwie 1 z probabilistycznym modelem predykcji konformalnej **KNN-CAD** w Warstwie 2.

---

## 1. Cel i założenia architektoniczne

System pełni rolę lekkiego, strumieniowego detektora intruzów (NIDS) przystosowanego do pracy na bramkach brzegowych IoT (**Edge IoT**), gdzie zasoby CPU i RAM są ograniczone, a ruch sieciowy bywa silnie niezbalansowany (np. masowe skanowanie portów przez botnet Mirai stanowiące ponad 99% przepływów).

| Komponent | Rola w systemie | Uzasadnienie |
| :--- | :--- | :--- |
| **Warstwa 1: Filtr Heurystyczny ($O(1)$)** | Pierwsza linia obrony (*Fast Path*) – natychmiastowe wycinanie masowych, znanych wektorów ataku (PortScan, DDoS) oraz flagowanie podejrzanej komunikacji C&C. | Odciąża Warstwę 2 z większości powtarzalnego ruchu złośliwego, wielokrotnie przyspieszając system i chroniąc okno referencyjne przed zatruciem modelu (*model poisoning*). |
| **Warstwa 2: KNN-CAD (Conformal $p$-value)** | Druga linia obrony (*Deep Path*) – probabilistyczna detekcja złożonych i nieznanych ataków (*zero-day*, C&C, `Attack`). | Wykrywa subtelne anomalie pominięte przez reguły deterministyczne z kontrolowanym poziomem istotności ($\epsilon = 0{,}05$), operując wyłącznie na oczyszczonym podzbiorze strumienia. |

**Kluczowe zasady projektowe:**
1. **Przetwarzanie strumieniowe:** odczyt logów rekord po rekordzie bez ładowania całych plików do pamięci RAM.
2. **Architektura kaskadowa (*Early-Exit Cascade*):** próbki zaklasyfikowane w Warstwie 1 jako `MALICIOUS_CERTAIN` kończą przetwarzanie natychmiast, bez skalowania i bez kosztownego wyszukiwania $k$-najbliższych sąsiadów w Warstwie 2.
3. **Kalibracja wyłącznie na czystym ruchu `Benign`:** skaler (`StandardScaler`) oraz statyczne okno referencyjne $W$ dla KNN-CAD budowane są offline wyłącznie na ruchu prawidłowym (brak wycieku danych i odporność na *model poisoning*).
4. **Gotowość do badań ablacyjnych:** jeden natywny plik wykonywalny w C++20 z flagą `--mode` (`heuristic`, `knncad`, `cascade`) oraz wbudowanym modułem pomiarowym `ResourceMonitor`.

---

## 2. Diagram przepływu danych

```mermaid
flowchart TD
    IN["Strumień wejściowy<br/>IoT-23 conn.log.labeled (Zeek)"] --> FE["Moduł 1: Stream Ingestor & Feature Extractor<br/>(parsowanie per-flow + okno 15s per IP)"]

    FE --> T1{"Moduł 2: Warstwa 1 – Heurystyka O(1)<br/>H1: PortScan | H2: DDoS | H3: C&C Beaconing"}

    T1 -- "MALICIOUS_CERTAIN<br/>(Early-Exit: PortScan / silny DDoS)" --> FUS["Moduł 4: Decision & Reporting Engine<br/>(alert, macierz pomyłek, statystyki)"]
    T1 -- "SUSPICIOUS<br/>(C&C / słabszy DDoS)" --> T2["Moduł 3: Warstwa 2 – KNN-CAD<br/>Leniwe skalowanie + odległość do k=3 sąsiadów (W=500)<br/>Predykcja konformalna -> p-value"]
    T1 -- "PASS<br/>(brak dopasowania reguł)" --> T2

    T2 --> DEC{"Test istotności p-value<br/>PASS: p_t < 0.05 (Score > 0.95)<br/>SUSPICIOUS: p_t < 0.10 (Score > 0.90)"}
    DEC -- "Anomalia<br/>(Zero-day / C&C / Attack)" --> FUS
    DEC -- "Ruch prawidłowy<br/>(Benign)" --> OK["Akceptacja przepływu<br/>(Benign)"]

    MON["Moduł 5: ResourceMonitor & Telemetry<br/>(Latency p50/p95/p99, Throughput, RAM RSS, CPU%, Offload Ratio)"] -. "Próbkowanie w tle" .-> T1
    MON -. "Próbkowanie w tle" .-> T2
```

---

## 3. Analizowane dane i inżynieria cech (Moduł 1)

### 3.1. Wybrane scenariusze zbioru IoT-23
Dane wejściowe to chronologicznie posortowane strumienie logów Zeek (`conn.log.labeled`) przygotowane przez `python/preprocess.py`:
- **`CTU-IoT-Malware-Capture-34-1`** (23 145 przepływów): `DDoS` (14 394), `C&C` (6 706), `Benign` (1 923), `PortScan` (122) – weryfikacja reguł DDoS/C&C i detekcji Warstwy 2.
- **`CTU-IoT-Malware-Capture-1-1`** (1 008 748 przepływów): zbalansowany ruch `Benign` (469 275) + `PortScan` (539 465) + `C&C` (8) – budowa czystego okna referencyjnego i ocena fałszywych alarmów.
- **`CTU-IoT-Malware-Capture-48-1`** (3 394 338 przepływów): scenariusz Mirai (`PartOfAHorizontalPortScan` 99,76%, `Attack` 2 752, `C&C-*` 1 733, `Benign` 3 734) – główny benchmark wydajnościowy, w 100% wyłączony z fazy kalibracji.

### 3.2. Wektor 34 cech (per-flow + okno przesuwne 15 s)
Dla każdego przepływu stanowy ekstraktor z inkrementalnym oknem przesuwnym $W_{\text{time}} = 15\text{ s}$ ($O(1)$ per źródłowy adres IP `id.orig_h`) wyznacza **34 cechy**:

| Grupa cech (liczba) | Cechy | Rola w systemie |
| :--- | :--- | :--- |
| **Metryki przepływu (8)** | `duration`, `orig_bytes`, `resp_bytes`, `missed_bytes`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes` | Podstawowe wolumeny i czas trwania połączenia. |
| **Cechy asymetrii (2)** | `bytes_ratio = (orig_bytes+1)/(resp_bytes+1)`<br>`pkts_ratio = (orig_pkts+1)/(resp_pkts+1)` | Wykrywanie jednokierunkowego zalewania (DDoS) i skanów bez odpowiedzi. |
| **Okno przesuwne 15 s per IP (4)** | `win_flow_count`, `win_unique_dst_ports`, `win_unique_dst_ips`, `win_s0_rej_ratio` | Rozróżnienie skanowania wertykalnego, horyzontalnego i floodingu. |
| **Cechy czasowe IP (2)** | `ip_evol_iat` (odstęp od poprzedniego przepływu z IP)<br>`ip_iat_std` (odchylenie std. interwałów do tego samego celu) | Niskie `ip_evol_iat` wykrywa flooding; niskie `ip_iat_std` wykrywa okresowy **C&C Beaconing**. |
| **Flagi usług IoT (7)** | `is_mqtt`, `is_http`, `is_https`, `is_dns`, `is_ssh`, `is_telnet`, `is_dhcp` | Kontekst popularnych protokołów warstwy aplikacji IoT. |
| **One-Hot protokołu i stanu TCP (11)** | `proto_{tcp,udp,icmp}` (3)<br>`state_{SF,S0,REJ,RSTO,RSTR,RSTOS0,S1,OTH}` (8) | Eliminacja surowych adresów IP i `uid` z przestrzeni metrycznej KNN-CAD. |

### 3.3. Transformacja i skalowanie (leniwe)
Przed przekazaniem wektora do Warstwy 2 cechy ciągłe i licznikowe (indeksy `0..15`) poddawane są kompresji logarytmicznej $\ln(1 + \max(0, x))$, a następnie wszystkie 34 cechy standaryzowane są przez `StandardScaler` (`models/scaler.json`) dopasowany **wyłącznie na czystym ruchu `Benign`**. Skalowanie jest pomijane dla przepływów rozstrzygniętych w Warstwie 1.

---

## 4. Warstwa 1: Filtr Heurystyczny – Fast Path (Moduł 2)

Deterministyczny silnik reguł dziedzinowych o złożoności czasowej $O(1)$ i zerowej alokacji pamięci w trakcie detekcji. Progi są konfigurowalne w `configs/heuristics.json`.

1. **H1 – Skanowanie portów (Vertical & Horizontal PortScan):**
   - `conn_state` $\in$ `{S0, REJ, RSTR, RSTOS0}` $\land$ `orig_bytes < 100` $\land$ `resp_bytes == 0` $\land$ (`win_unique_dst_ports >= 5` $\lor$ `win_unique_dst_ips >= 5` $\lor$ (`win_flow_count >= 3` $\land$ `win_s0_rej_ratio >= 0.8`)).
   - Wynik: **`MALICIOUS_CERTAIN`** (*Early-Exit* – pomija Warstwę 2).

2. **H2 – DDoS / Flooding:**
   - *Wariant silny (`MALICIOUS_CERTAIN`):* `win_flow_count >= 50` w oknie 15 s $\land$ (`pkts_ratio >= 5.0` $\lor$ `resp_pkts == 0`).
   - *Wariant umiarkowany (`SUSPICIOUS`):* (`orig_bytes > 5000` $\land$ `resp_bytes == 0`) $\lor$ (`win_flow_count >= 15` $\land$ `ip_evol_iat < 0.05`).

3. **H3 – C&C Beaconing:**
   - `win_flow_count >= 4` $\land$ `orig_bytes < 1000` $\land$ `0 <= ip_iat_std < 1.5` $\land$ `!is_dns` $\land$ `!is_dhcp`.
   - Wynik: **`SUSPICIOUS`** – kierowane do weryfikacji probabilistycznej w Warstwie 2 z zaostrzonym progiem istotności $\epsilon_{\text{susp}} = 0{,}10$.

---

## 5. Warstwa 2: Detektor Probabilistyczny – KNN-CAD (Moduł 3)

Warstwa 2 realizuje algorytm **KNN-CAD** (*K-Nearest Neighbors Conformal Anomaly Detection*) dla przepływów ze statusem `PASS` lub `SUSPICIOUS`.

### 5.1. Formalizm matematyczny
Dla znormalizowanego wektora cech $\mathbf{x}_t \in \mathbb{R}^{34}$:

1. **Miara odmienności (*Non-Conformity Measure*, NCM):**  
   Suma odległości euklidesowych do $k = 3$ najbliższych sąsiadów w statycznym oknie referencyjnym $\mathcal{R} = \{\mathbf{r}_1, \dots, \mathbf{r}_W\}$ ($W = 500$ czystych próbek `Benign`):
   $$\alpha_t = \sum_{j=1}^{k} \left\| \mathbf{x}_t - \text{NN}_j(\mathbf{x}_t; \mathcal{R}) \right\|_2$$
2. **Kalibracja konformalna ($p$-value):**  
   Każdy punkt referencyjny ma prekomputowaną miarę odmienności $\alpha_i^{\text{ref}}$ (posortowaną rosnąco). Wartość $p_t \in (0, 1]$ wyznaczana jest w czasie $O(\log W)$ przez `std::lower_bound`:
   $$p_t = \frac{\left|\{ i \in \{1, \dots, W\} : \alpha_i^{\text{ref}} \ge \alpha_t \}\right| + 1}{W + 1}$$
3. **Wskaźnik anomalii i decyzja:**
   $$\text{Score}_{\text{KNN-CAD}}(\mathbf{x}_t) = 1 - p_t \in [0, 1)$$
   - Dla `PASS`: anomalia, gdy $p_t < \epsilon_{\text{pass}} = 0{,}05$ ($\text{Score} > 0{,}95$).
   - Dla `SUSPICIOUS`: anomalia, gdy $p_t < \epsilon_{\text{susp}} = 0{,}10$ ($\text{Score} > 0{,}90$).

### 5.2. Optymalizacje niskopoziomowe i odporność
- **Ciągły układ pamięci (`ref_flat_`):** macierz $500 \times 34$ zajmuje ok. 136 KB i mieści się w całości w pamięci podręcznej L2 procesora; wyszukiwanie top-$k$ odbywa się w statycznej tablicy na stosie (zero alokacji na stercie), z opóźnionym `std::sqrt` (wywoływanym 3 razy zamiast 500).
- **Odporność na *model poisoning*:** statyczne okno referencyjne (`adaptive_update = false`) uniemożliwia zatrucie profilu normalności nawet podczas wielomilionowego ataku.

---

## 6. Tryby badań ablacyjnych i telemetria (Moduły 4 i 5)

| Tryb (`--mode`) | Przepływ przetwarzania | Cel w eksperymentach |
| :--- | :--- | :--- |
| `heuristic` | Tylko Warstwa 1. | Górna granica przepustowości i ocena samych reguł dziedzinowych. |
| `knncad` | Tylko Warstwa 2 (100% przepływów do KNN-CAD). | Punkt odniesienia jakości i wydajności samodzielnego modelu probabilistycznego. |
| `cascade` *(docelowy)* | **Hybryda kaskadowa:** *Early-Exit* dla `MALICIOUS_CERTAIN`, zaostrzone $\epsilon_{\text{susp}}$ dla `SUSPICIOUS`. | Główna architektura systemu – maksymalna przepustowość przy pełnej czułości. |

**Metryki zbierane przez `ResourceMonitor` (wątek tła co 100 ms):**
- **Jakościowe:** Accuracy, Precision, Recall, F1 (kl. 1), Macro F1, Weighted F1, macierze pomyłek (`TP, TN, FP, FN`).
- **Wydajnościowe:** Throughput `[flows/s]`, Latency per-flow (`p50`, `p95`, `p99` w $\mu\text{s}$), Peak/Avg RAM (`RSS` w MB), Avg/Peak CPU (`%`), oraz **Tier-1 Offload Ratio** (`%` przepływów rozstrzygniętych w Warstwie 1).

---

## 7. Stos technologiczny i struktura repozytorium

- **Silnik strumieniowy (`cpp/`):** C++20 (wyłącznie STL + własny `simple_json.hpp`, brak zewnętrznych zależności).
- **Narzędzia offline (`python/`):** Python 3.10+ (`numpy`, `pandas`, `scikit-learn`, `matplotlib`) – przygotowanie danych, kalibracja `scaler.json` i `knncad_ref.json`, testy jednostkowe, uruchamianie benchmarków i generowanie wykresów.
- **Symulacja Edge IoT (`docker/`):** `Dockerfile.edge` uruchamiany z limitami zasobów (`--cpus="1.0" --memory="512m"`).

```text
iot-hybrid-ids/
├── ARCHITECTURE.md               # Ten dokument
├── README.md                     # Instrukcja uruchomienia
├── configs/
│   └── heuristics.json           # Progi Warstwy 1 i parametry KNN-CAD
├── models/
│   ├── scaler.json               # Parametry StandardScaler (ruch Benign)
│   └── knncad_ref.json           # Okno referencyjne W=500 + posortowane alpha_ref
├── cpp/
│   ├── CMakeLists.txt
│   ├── include/
│   │   ├── simple_json.hpp
│   │   ├── flow_record.hpp
│   │   ├── feature_extractor.hpp
│   │   ├── heuristic_filter.hpp
│   │   ├── knncad_detector.hpp
│   │   ├── hybrid_pipeline.hpp
│   │   └── resource_monitor.hpp
│   └── src/
│       └── main.cpp              # CLI: --mode [heuristic|knncad|cascade]
├── python/
│   ├── download_data.py          # Pobieranie 3 scenariuszy IoT-23
│   ├── preprocess.py             # Czyszczenie, sortowanie i podział train/val
│   ├── calibrate_knncad.py       # Budowa scaler.json i knncad_ref.json
│   ├── run_benchmarks.py         # Orkiestrator serii testów
│   └── evaluate_plots.py         # Generator wykresów i tabel LaTeX
├── docker/
│   └── Dockerfile.edge           # Środowisko symulujące bramkę brzegową IoT
└── tests/
    └── test_components.py        # Testy jednostkowe modułów
```
