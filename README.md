# IoT-HybridGuard

Hybrydowy system detekcji anomalii sieciowych dla środowisk IoT napisany w C++20. Łączy szybki filtr heurystyczny w Warstwie 1 z probabilistycznym detektorem konformalnym KNN-CAD w Warstwie 2 w architekturze kaskadowej.

- **Warstwa 1 (Heurystyka):** reguły dla skanowania portów (Vertical/Horizontal PortScan), ataków DDoS/flooding oraz komunikacji C&C Beaconing.
- **Warstwa 2 (KNN-CAD):** nieparametryczna detekcja anomalii oparta na odległości do k najbliższych sąsiadów i kalibracji konformalnej (p-value) w czystym oknie referencyjnym ruchu normalnego.
- **Monitoring wydajności (`ResourceMonitor`):** pomiar przepustowości (przepływy/s), opóźnień (p50/p95/p99), zużycia pamięci RAM (RSS), obciążenia CPU oraz współczynnika odciążenia Warstwy 1.

Szczegóły techniczne znajdują się w [ARCHITECTURE.md](ARCHITECTURE.md).

## Wymagania

- Kompilator C++20 (`cl.exe` z Visual Studio 2022 na Windows albo `g++` >= 11 / `clang++` >= 14 i `cmake` na Linuxie) – silnik C++ nie wymaga żadnych zewnętrznych bibliotek.
- Python 3.10+ (`numpy`, `pandas`, `scikit-learn`, `matplotlib`, `psutil`) – do pobrania/przetworzenia danych, kalibracji, testów jednostkowych i wyrysowania wykresów.

## Przygotowanie danych i kalibracja

Pobranie trzech scenariuszy ze zbioru IoT-23 (`Capture-34-1`, `Capture-1-1`, `Capture-48-1`), przetworzenie do strumieni CSV oraz kalibracja skalera i okna referencyjnego KNN-CAD:

```powershell
python python/download_data.py
python python/preprocess.py
python python/calibrate_knncad.py
```

Gotowe pliki `models/scaler.json` i `models/knncad_ref.json` są już w repozytorium, więc krok kalibracji można pominąć.

## Testy jednostkowe

```powershell
python -m unittest discover -s tests -v
```

## Kompilacja silnika C++20

Windows (Developer PowerShell dla Visual Studio 2022):
```powershell
cl /std:c++20 /O2 /EHsc /I cpp\include cpp\src\main.cpp /Fe:cpp\build\iot_hybrid_guard.exe psapi.lib
```

Linux / macOS:
```bash
cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build --parallel
```

## Uruchamianie

Pojedynczy przebieg (dostępne tryby `--mode`: `heuristic`, `knncad`, `cascade`):

```powershell
.\cpp\build\iot_hybrid_guard.exe --mode cascade --input data\processed\capture_48_1_stream.csv --output results\capture_48_1_cpp_cascade.json
```

Pełna seria testów wydajnościowych i wygenerowanie wykresów:

```powershell
python python/run_benchmarks.py --engines cpp --scenarios capture_34_1 capture_1_1 capture_48_1
python python/evaluate_plots.py
```

## Uruchomienie w Dockerze (symulacja limitów Edge IoT)

```bash
docker build -f docker/Dockerfile.edge -t iot-hybrid-guard .
docker run --rm --cpus="1.0" --memory="512m" -v "$PWD/data:/app/data" iot-hybrid-guard --mode cascade --input /app/data/processed/capture_48_1_stream.csv
```
