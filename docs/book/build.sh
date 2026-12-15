#!/bin/sh
# Build the site into docs/book/book/html: the book, the browser verifier at
# /verify/, llms.txt and llms-full.txt. Fails on any mdBook warning.
# Needs mdbook, and crates/tamperlog-wasm/build-web.sh run first.
set -eu
cd "$(dirname "$0")"
site="${SITE_URL:-https://tamperlog.satyakwok.dev}"
log="$(mktemp)"
mdbook build 2>&1 | tee "$log"
if grep -Eq 'WARN|ERROR' "$log"; then
  echo "mdbook build reported warnings or errors" >&2
  exit 1
fi
cp ../../assets/how-it-works.svg book/html/how-it-works.svg
test -f ../../crates/tamperlog-wasm/web/pkg/tamperlog_wasm_bg.wasm
rm -rf book/html/verify
cp -R ../../crates/tamperlog-wasm/web book/html/verify
python3 build-llms.py book "$site"
python3 check-links.py book/html "$site"
test "$(cat book/html/CNAME)" = "${site#https://}"
