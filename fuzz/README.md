# Fuzzing

libFuzzer targets for what a Bedrock server sends a client, built with ASan and UBSan, so an
out-of-bounds read, a use-after-free, undefined behaviour, a hang or a runaway allocation is a finding.

| Target | Input |
|---|---|
| `fuzz_session` | a batch into a never-connected `Session`: the batch split, each packet's header, and the session's own handling of the login, resource pack and spawn packets |
| `fuzz_batch` | a compressed batch through `BatchCodec::decode` (algorithm byte, raw deflate, packet split) |
| `fuzz_nbt` | network and little-endian NBT |
| `fuzz_nethernet` | what a NetherNet peer sends: data-channel segments, LAN discovery datagrams, signal text, SDP answers, identity assertions (the first byte picks one) |

They need a clang that ships libFuzzer. Apple's does not; Homebrew's (`brew install llvm`) does.

## The corpus

A corpus is the set of inputs a fuzzer has found that reach new code. It is local: `corpus/<target>/`
is where it lives, and git ignores it, so each checkout builds its own by running the fuzzers.
`./make_seeds <dir>` writes a few well-formed inputs per target to start from.

The exception is `corpus/<target>/regression-*`: inputs that once broke a reader. Those are tracked;
keep them. `ctest` in the fuzz build replays the seeds, the regressions and any local corpus once
(seconds, no fuzzing).

## Running

```sh
cmake -S . -B build-fuzz -DNAVIGLI_FUZZ=ON -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=/opt/homebrew/opt/llvm/bin/clang \
    -DCMAKE_CXX_COMPILER=/opt/homebrew/opt/llvm/bin/clang++
cmake --build build-fuzz
ctest --test-dir build-fuzz                            # replay seeds and past findings
cd build-fuzz && mkdir -p crashes ../fuzz/corpus/session
# New inputs go to the first directory, the local corpus; the seeds are read as a start.
./fuzz_session -max_total_time=600 -timeout=10 -rss_limit_mb=4096 -artifact_prefix=crashes/session- \
    ../fuzz/corpus/session seeds/session
```

A finding is written to `crashes/<target>-<kind>-<hash>`. Replay one with `./fuzz_<target> <file>`;
once fixed, copy it to `corpus/<target>/regression-<what>` so the replay keeps checking it.

`fuzz_session` writes completed pack downloads to a scratch `/tmp/navigli-fuzz-packs-*` directory.
