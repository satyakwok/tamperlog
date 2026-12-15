# Terminal demo for the README: assets/demo.gif
#
# Regenerate from the repository root:
#   cargo build --release --target x86_64-unknown-linux-musl --bin tamperlog --example demo
#   mkdir -p .demo-bin
#   cp target/x86_64-unknown-linux-musl/release/tamperlog .demo-bin/
#   cp target/x86_64-unknown-linux-musl/release/examples/demo .demo-bin/make-demo-chain
#   docker run --rm -u "$(id -u)" -e HOME=/tmp -v "$PWD:/vhs" ghcr.io/charmbracelet/vhs assets/demo.tape

Output assets/demo.gif

Set Shell "bash"
Set FontSize 18
Set Width 1340
Set Height 470
Set Padding 24
Set Framerate 20
Set TypingSpeed 30ms
Set Theme "GitHub Dark"

Hide
Type `export PS1='$ ' PATH=/vhs/.demo-bin:$PATH AUDIT_KEYS=1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a && cd $(mktemp -d) && clear`
Enter
Show

Type "make-demo-chain"
Enter
Sleep 1s
Type "tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS"
Enter
Sleep 2s

Type "# change the amount in row 3 from 990 to 99"
Enter
Type "sed -i '4s/:990/:99/' chain.jsonl"
Enter
Type "tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS"
Enter
Sleep 2.5s

Type "# start over, then delete rows 4 and 5"
Enter
Type "make-demo-chain && sed -i '5,6d' chain.jsonl"
Enter
Type "tamperlog verify --input chain.jsonl --anchors anchors.jsonl --key-env AUDIT_KEYS"
Enter
Sleep 3s
