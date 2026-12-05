# RQ2 replay: amortized PQ attestation of AM telemetry (real data)

Data: NIST AMMT Overhang Part X4 (mds2-2233), DAQ and melt-pool camera, layers [125, 250]; our Ender-3 bundle. Recorder signs Ed25519+ML-DSA-65 checkpoints (3373 B, 0.47 ms). CPU is measured by running the real samples through each scheme in Python on this laptop (Raspberry Pi 5 pending). Time to evidence is the worst case: the interval, plus signing, plus a commit (witnessed log p50 64.09 ms from rq1_net_latest; Fabric bridge write p50 402.7–413.3 ms from the Electronics paper).

Camera rate: 10 kHz from the dataset paper; layer 125 data give 15,488 frames over 1.51-1.53 s of laser-on time (P > 10-50 W in the DAQ), i.e. about 10,200 frames/s.

| Stream | Interval | Samples per checkpoint | Scheme | Signature B/sample | Proof for one sample (B) | CPU (cores) | Evidence ≤ (ms, log) | Rewritable samples |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| NIST AMMT DAQ layer 125 | 0.01 s | 1,000 | chain | 3.3730 | 16,000 | 0.204 | 74.6 | 1,000 |
| NIST AMMT DAQ layer 125 | 0.01 s | 1,000 | tree | 3.3730 | 320 | 0.391 | 74.6 | 1,000 |
| NIST AMMT DAQ layer 125 | 0.1 s | 10,000 | chain | 0.3373 | 160,000 | 0.143 | 164.6 | 10,000 |
| NIST AMMT DAQ layer 125 | 0.1 s | 10,000 | tree | 0.3373 | 448 | 0.303 | 164.6 | 10,000 |
| NIST AMMT DAQ layer 125 | 1.0 s | 100,000 | chain | 0.0337 | 1,600,000 | 0.138 | 1,064.6 | 100,000 |
| NIST AMMT DAQ layer 125 | 1.0 s | 100,000 | tree | 0.0337 | 544 | 0.306 | 1,064.6 | 100,000 |
| NIST AMMT DAQ layer 250 | 0.01 s | 1,000 | chain | 3.3730 | 16,000 | 0.190 | 74.6 | 1,000 |
| NIST AMMT DAQ layer 250 | 0.01 s | 1,000 | tree | 3.3730 | 320 | 0.361 | 74.6 | 1,000 |
| NIST AMMT DAQ layer 250 | 0.1 s | 10,000 | chain | 0.3373 | 160,000 | 0.145 | 164.6 | 10,000 |
| NIST AMMT DAQ layer 250 | 0.1 s | 10,000 | tree | 0.3373 | 448 | 0.305 | 164.6 | 10,000 |
| NIST AMMT DAQ layer 250 | 1.0 s | 100,000 | chain | 0.0337 | 1,600,000 | 0.133 | 1,064.6 | 100,000 |
| NIST AMMT DAQ layer 250 | 1.0 s | 100,000 | tree | 0.0337 | 544 | 0.306 | 1,064.6 | 100,000 |
| NIST AMMT melt-pool camera layer 125 | 0.01 s | 100 | chain | 33.7300 | 1,600 | 0.234 | 74.6 | 100 |
| NIST AMMT melt-pool camera layer 125 | 0.01 s | 100 | tree | 33.7300 | 224 | 0.267 | 74.6 | 100 |
| NIST AMMT melt-pool camera layer 125 | 0.1 s | 1,000 | chain | 3.3730 | 16,000 | 0.184 | 164.6 | 1,000 |
| NIST AMMT melt-pool camera layer 125 | 0.1 s | 1,000 | tree | 3.3730 | 320 | 0.211 | 164.6 | 1,000 |
| NIST AMMT melt-pool camera layer 125 | 1.0 s | 10,000 | chain | 0.3373 | 160,000 | 0.169 | 1,064.6 | 10,000 |
| NIST AMMT melt-pool camera layer 125 | 1.0 s | 10,000 | tree | 0.3373 | 448 | 0.215 | 1,064.6 | 10,000 |
| NIST AMMT melt-pool camera layer 250 | 0.01 s | 100 | chain | 33.7300 | 1,600 | 0.233 | 74.6 | 100 |
| NIST AMMT melt-pool camera layer 250 | 0.01 s | 100 | tree | 33.7300 | 224 | 0.259 | 74.6 | 100 |
| NIST AMMT melt-pool camera layer 250 | 0.1 s | 1,000 | chain | 3.3730 | 16,000 | 0.179 | 164.6 | 1,000 |
| NIST AMMT melt-pool camera layer 250 | 0.1 s | 1,000 | tree | 3.3730 | 320 | 0.215 | 164.6 | 1,000 |
| NIST AMMT melt-pool camera layer 250 | 1.0 s | 10,000 | chain | 0.3373 | 160,000 | 0.168 | 1,064.6 | 10,000 |
| NIST AMMT melt-pool camera layer 250 | 1.0 s | 10,000 | tree | 0.3373 | 448 | 0.206 | 1,064.6 | 10,000 |
| Ender-3 OctoPrint (CCNC bundle_cube_done) | 60.0 s | 12 | chain | 281.0833 | 192 | 0.000 | 60,064.6 | 12 |
| Ender-3 OctoPrint (CCNC bundle_cube_done) | 60.0 s | 12 | tree | 281.0833 | 128 | 0.000 | 60,064.6 | 12 |
| Ender-3 OctoPrint (CCNC bundle_cube_done) | 300.0 s | 59 | chain | 57.1695 | 960 | 0.000 | 300,064.6 | 59 |
| Ender-3 OctoPrint (CCNC bundle_cube_done) | 300.0 s | 59 | tree | 57.1695 | 192 | 0.000 | 300,064.6 | 59 |

**Per-sample signing (baseline, ML-DSA-44):** NIST AMMT DAQ layer 125: 25.66 cores and +65.4x data; NIST AMMT DAQ layer 250: 25.66 cores and +63.7x data; NIST AMMT melt-pool camera layer 125: 2.95 cores and +0.2x data; NIST AMMT melt-pool camera layer 250: 2.95 cores and +0.2x data; Ender-3 OctoPrint (CCNC bundle_cube_done): 0.00 cores and +22.8x data.

Proof for one sample: tree = inclusion proof (32 B × ⌈log₂ n⌉); chain = previous head plus the hashes of every later sample in the interval (shown for a sample in mid-interval; a sample at the start needs ~32 B × n). Every row's proof was checked against its signed checkpoint.

Skipped (interval longer than the real recording; not padded): NIST AMMT DAQ layer 125 at 10.0 s needs 1,000,000 samples, has 415,744; NIST AMMT DAQ layer 250 at 10.0 s needs 1,000,000 samples, has 366,592; NIST AMMT melt-pool camera layer 125 at 10.0 s needs 100,000 samples, has 15,488; NIST AMMT melt-pool camera layer 250 at 10.0 s needs 100,000 samples, has 25,216; Ender-3 OctoPrint (CCNC bundle_cube_done) at 900.0 s needs 177 samples, has 115.

