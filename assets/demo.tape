# Terminal demo for the README: assets/demo.gif
#
# Regenerate from the repository root:
#   cargo build --release --target x86_64-unknown-linux-musl --bin tamperlog --example demo
#   mkdir -p .demo-bin
#   cp target/x86_64-unknown-linux-musl/release/tamperlog .demo-bin/
#   cp target/x86_64-unknown-linux-musl/release/examples/demo .demo-bin/make-demo-chain
#   docker run --rm -u "$(id -u)" -e HOME=/tmp -v "$PWD:/vhs" ghcr.io/charmbracelet/vhs assets/demo.tape
#
# `verify` is a shell function for the full command (see the README) that
# shortens hashes to 8 characters so lines fit on a phone screen.

Output assets/demo.gif

Set Shell "bash"
Set FontSize 26
Set Width 940
Set Height 625
Set Padding 16
Set Framerate 15
Set TypingSpeed 40ms
Set Theme "GitHub Dark"

Hide
Type `export PS1='$ ' PATH=/vhs/.demo-bin:$PATH AUDIT_KEYS=1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a && cd $(mktemp -d)`
Enter
Type `verify() { tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS | sed -E 's/([0-9a-f]{8})[0-9a-f]{56}/\1.../g'; return ${PIPESTATUS[0]}; }; clear`
Enter
Show

Type "# verify = tamperlog verify on the export"
Enter
Type "make-demo-chain"
Enter
Sleep 1s
Type "verify"
Enter
Sleep 2s

Type "# edit row 3: amount 990 to 99"
Enter
Type "sed -i '4s/:990/:99/' chain.jsonl"
Enter
Type "verify"
Enter
Sleep 2s

Type "# start over, delete rows 4 and 5"
Enter
Type "make-demo-chain; sed -i 5,6d chain.jsonl"
Enter
Sleep 1s
Type "verify"
Enter
Sleep 3.5s
