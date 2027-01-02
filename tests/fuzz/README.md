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
| `operation` | The login description carried by protocol 4 |
| `hello` | Windows Hello registration data, proof envelopes and local pipe frames |
| `tpm_attestation` | What a TPM says about a login key, and the certificates for it |
| `supervisor` | Packets on the socket of `serve-deadline` (Linux only) |

The answers of EMV cards are not covered.

`corpus/` has correct samples and samples that are almost correct. The fuzzer
starts from them. All keys and certificates in them were made up for these
tests.

The CI job `fuzz (linux)` runs every target for one minute. To run one yourself:

```sh
cmake -S . -B build/fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ -DBUILD_TESTING=OFF \
  -DPYLOROS_BUILD_FUZZERS=ON -DPYLOROS_BUILD_PAM=OFF
cmake --build build/fuzz --parallel --target http_fuzzer
mkdir -p build/fuzz/new
build/fuzz/http_fuzzer -max_total_time=60 -dict=tests/fuzz/http.dict \
  -artifact_prefix=build/fuzz/ build/fuzz/new tests/fuzz/corpus/http
```

When a rule is broken, the fuzzer stops and saves the input as
`build/fuzz/crash-<hash>`. The CI job keeps such files and the logs in its
artifact `fuzz-findings`. Run the target on that file to see the defect again:

```sh
build/fuzz/http_fuzzer build/fuzz/crash-<hash>
```

Fix the code and copy the file to `tests/fuzz/corpus/<target>/` under a name
that says what it is. The ordinary tests `fuzz_corpus_<target>` replay the
corpus on every platform, so the defect cannot come back.

The rules find a parser that breaks its own promises. They do not find every
parser that has become too lenient, for example one that accepts a header
twice. The unit tests check these cases.
