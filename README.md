# IoT-HybridGuard

**Hybrydowy system detekcji anomalii dla środowisk IoT** łączący:
- **Warstwę 1 (`part1`):** szybki filtr heurystyczny $O(1)$ (H1: Vertical/Horizontal PortScan, H2: DDoS/Flooding, H3: C&C Beaconing),
- **Warstwę 2 (`part2`):** probabilistyczny detektor konformalny **KNN-CAD** ($k$-NN + $p$-value w oknie czystego ruchu `Benign`),
- **Moduł benchmarkingu (`part2`):** `ResourceMonitor` (Throughput, Latency p50/p95/p99, RAM RSS, CPU%, *Tier-1 Offload Ratio*).

Szczegóły projektu opisano w [ARCHITECTURE.md](ARCHITECTURE.md).

## Szybki start

### 1. Przygotowanie danych i kalibracja KNN-CAD
```powershell
python python/download_data.py
python python/preprocess.py
python python/calibrate_knncad.py
```

### 2. Testy jednostkowe modułów
```powershell
python -m unittest discover -s tests -v
```

### 3. Kompilacja silnika C++20
**Windows (Visual Studio 2022 Developer Command Prompt):**
```powershell
cl /std:c++20 /O2 /EHsc /I cpp\include cpp\src\main.cpp /Fe:cpp\build\iot_hybrid_guard.exe psapi.lib
```
**Linux / CMake:**
```bash
cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build --parallel
```

### 4. Uruchomienie pojedynczego trybu
```powershell
# C++20
.\cpp\build\iot_hybrid_guard.exe --mode cascade --input data\processed\capture_48_1_stream.csv --output results\capture_48_1_cpp_cascade.json

# Python (referencyjny)
python python/hybrid_runner.py --mode cascade --input data/processed/capture_34_1_stream.csv
```

### 5. Pełna matryca benchmarków i wykresy do referatu
```powershell
python python/run_benchmarks.py --engines cpp --scenarios capture_34_1 capture_1_1 capture_48_1
python python/evaluate_plots.py
```

### 6. Symulacja bramki brzegowej IoT (Docker)
```bash
docker build -f docker/Dockerfile.edge -t iot-hybrid-guard .
docker run --rm --cpus="1.0" --memory="512m" -v "$PWD/data:/app/data" iot-hybrid-guard --mode cascade --input /app/data/processed/capture_48_1_stream.csv
```
