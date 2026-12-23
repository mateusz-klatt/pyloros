# Fuzz tests

These programs feed made-up data to the code that reads data from outside, and
check a few rules on everything it accepts. For example, a request that is
written and read again must stay the same. They use Clang's libFuzzer with the
address and undefined-behavior sanitizers.

| Target | Data |
| --- | --- |
| `http` | Messages between a Linux host and the reader proxy, in both directions |
| `config` | `remote.conf` and `proxy.conf` |
| `piv` | Answers of a PIV token |
| `supervisor` | Packets on the socket of `serve-deadline` (Linux only) |

The answers of EMV cards are not covered.

`corpus/` has correct samples and samples that are almost correct. The fuzzer
starts from them. All keys and certificates in them were made up for these
tests.

The CI runs every target for one minute. To run one yourself:

```sh
cmake -S . -B build/fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ -DBUILD_TESTING=OFF -DPYLOROS_BUILD_FUZZERS=ON
cmake --build build/fuzz --parallel
mkdir -p build/fuzz/new
build/fuzz/http_fuzzer -max_total_time=60 -dict=tests/fuzz/http.dict \
  build/fuzz/new tests/fuzz/corpus/http
```

When a rule is broken, the fuzzer stops and saves the input as `crash-<hash>`.
Fix the code and copy that file to `tests/fuzz/corpus/<target>/` under a name
that says what it is. The ordinary tests `fuzz_corpus_<target>` replay the
corpus on every platform, so the defect cannot come back.
