#!/bin/sh
# Seeds the fuzz corpora from the test fixtures and the example zone.
# Run from the repository root before `cargo fuzz run <target>`.
set -eu
cd "$(dirname "$0")/.."
mkdir -p fuzz/corpus/message fuzz/corpus/handler fuzz/corpus/zonefile fuzz/corpus/name
cp crates/proto/tests/fixtures/*.bin fuzz/corpus/message/
cp crates/proto/tests/fixtures/*.bin fuzz/corpus/handler/
cp config/zones/*.zone crates/proto/tests/fixtures/*.zone fuzz/corpus/zonefile/
printf 'www.Example.COM.' > fuzz/corpus/name/plain
printf 'a\\.b\\\\c.\\255x' > fuzz/corpus/name/escapes
