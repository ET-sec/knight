# The commands of docs/quickstart.md for a CI job, in order, each quickstart-ci block in place of the quickstart block before it.
# docs/quickstart.md:31 quickstart-ci
export PYTHONPATH="$PWD/src"
# docs/quickstart.md:37 quickstart
knight opa install
# docs/quickstart.md:47 quickstart
printf '[evidence]\ncustody = "file"\n' >> "${KNIGHT_HOME:-$HOME/.knight}/knight.toml"
# docs/quickstart.md:55 quickstart
cp examples/scope/lab.yaml /tmp/lab.yaml
knight scope keygen --private /tmp/operator.key --public /tmp/operator.pub
knight scope sign /tmp/lab.yaml --key /tmp/operator.key
# docs/quickstart.md:67 quickstart
knight doctor --role lanes --key /tmp/operator.key
# docs/quickstart.md:94 quickstart-ci
knight anchor init --print-only --pub /tmp/operator.pub --scope /tmp/lab.yaml | bash
# docs/quickstart.md:100 quickstart
knight anchor check
# docs/quickstart.md:116 quickstart-ci
knight tools install --accept-lock "$(knight tools lock-hash)"
# docs/quickstart.md:122 quickstart
knight lab up
knight lab status
# docs/quickstart.md:133 quickstart
echo '{"engagement":"lab-001","run_id":"r1","lane":"scout","tool":"nmap","target":"juice-shop.lab.test","inputs":{"port_profile":"top100"}}' > /tmp/scan.json
knight run --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/scan.json --dry-run
# docs/quickstart.md:142 quickstart
knight run --scope /tmp/lab.yaml --pub /tmp/operator.pub --call /tmp/scan.json
# docs/quickstart.md:150 quickstart
knight assets lab-001 r1
knight graph lab-001
knight audit verify lab-001
# docs/quickstart.md:166 quickstart
knight lab down
