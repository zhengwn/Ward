# Whole-file fingerprints during segmented reads

## What changed

Ward still reports the SHA-256 of the entire file for every range. Previously, reading a file of size S in N calls made the runner process N × S bytes for hashing alone. Reusing a digest for serial reads of an unchanged file reduces that to S bytes.

The `generic-strings` adapter opts in with `supportsFileRanges: true`. Both `generic_strings_extract` and `generic_secret_scan` use the same runner logic. The exported `runTool` retains one entry in memory. Each MCP server has its own runner. A library caller can use `createToolRunner()` to isolate a sequence of reads or create a fresh runner to require a new digest. Separate CLI processes always start fresh.

- Offset zero always computes a fresh digest. A positive byte offset can reuse the previous successful digest when device, inode, size, birth time, modification time and change time match. The runner uses bigint stat values with nanosecond timestamps. Access time is excluded because reads may change it.
- Every call still validates the target and arguments and reads the requested range. Ward checks the file version after hashing and after the adapter runs. An observed version change within one call raises `TARGET_REJECTED`. Ward retains the digest only after result validation succeeds. The slot stores file metadata and a digest, with no paths, file contents, open handles or disk cache.
- A different version between calls triggers a fresh hash. Check `meta.target.sizeBytes` and `meta.target.sha256` before combining ranges. Restart at offset zero if either changes. Interleaved files or concurrent requests may require extra hash passes.
- Ward skips reuse for a zero inode or when both modification and change times are whole seconds. Metadata comparisons cannot guarantee an atomic snapshot. A filesystem that reports identical metadata for different contents, or a path that changes and changes back between checks, can hide modifications. Use an immutable local copy for mutable inputs or unreliable filesystems.

## Measurements

On macOS arm64 with Node.js v24.14.0, the original runner at `879a666` took **5,029 ms** to scan a 256 MiB synthetic log in 16 MiB ranges. The 16 full-file reads processed 4,096 MiB for hashing. Their combined stream time was 1,684 ms, of which **1,580 ms (31.4% of elapsed time)** came after the first pass. The three complete scans took 4,985–5,083 ms.

The table compares two modes of the optimized build. The control uses a fresh runner for every range. The other mode uses the same runner across all ranges. Timings are medians of three complete scans per mode, with the order alternating between trials.

| File (MiB) | Range (MiB) | Calls | Hash input (MiB), fresh → reused | Fresh (ms) | Reused (ms) | Elapsed time saved |
| ---------: | ----------: | ----: | -------------------------------: | ---------: | ----------: | -----------------: |
|         64 |          64 |     1 |                          64 → 64 |        862 |         860 |               0.3% |
|         64 |          16 |     4 |                         256 → 64 |        931 |         849 |               8.8% |
|         64 |           4 |    16 |                       1,024 → 64 |      1,294 |         864 |              33.2% |
|        256 |          64 |     4 |                      1,024 → 256 |      3,845 |       3,480 |               9.5% |
|        256 |          16 |    16 |                      4,096 → 256 |      5,292 |       3,499 |              33.9% |

For the 256 MiB file at 16 MiB per call the control took 5,128–5,305 ms and reuse took 3,475–3,538 ms. Hash stream time in the median runs fell from 1,898 ms to 116 ms. The single-call difference is within timing noise. Savings depend on the filesystem, CPU, segment count and input.

An additional one-trial smoke test of the npm command confirmed the same pass counts. Its 64 MiB file with 16 MiB ranges took 1,204 ms fresh and 1,297 ms reused, even though hash time dropped from 144 ms to 37 ms. A small saving can be lost in run-to-run variation. Regression tests check read counts and result correctness without wall-clock thresholds.

## Reproduce

Run `npm run bench:segments` from the repository root, or `npm run bench:segments -- 5` for five trials. Use a positive odd count. The [benchmark](../bench/segmented-scan.mjs) builds synthetic logs in a temporary directory, warms up with 4 MiB and removes the fixtures on exit. Allow about 324 MiB of temporary space. The benchmark runs separately from the test suite.

Each JSON line after the environment line reports the sample with median total time and the fastest and slowest totals. The script times serial calls to `generic_secret_scan` through the library, excluding startup, fixture generation, assertions and transport. It verifies each range, truncation state, empty findings and the full-file digest computed independently while generating the input.

The benchmark times the runner's hash stream from creation through its end event. This includes reading, waiting for I/O and updating SHA-256. It measures logical bytes passed through those streams, not physical disk traffic or CPU time alone. The OS page cache is warm. The no-match workload excludes line tracking for hits. Range overlap, lookahead and scanning still cost time, and `data.scannedBytes` continues to describe only the requested range.
