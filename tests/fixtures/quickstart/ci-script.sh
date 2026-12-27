# The commands of docs/quickstart.md for a CI job, in order, each quickstart-ci block in place of the quickstart block before it.
# docs/quickstart.md:29 quickstart-ci
export PYTHONPATH="$PWD/src"
# docs/quickstart.md:35 quickstart
knight opa install
# docs/quickstart.md:55 quickstart-ci
mkdir -p -m 700 ~/knight-lab
cp examples/scope/lab.yaml ~/knight-lab/lab.yaml
knight scope keygen --private ~/knight-lab/operator.key --public ~/knight-lab/operator.pub
knight scope sign ~/knight-lab/lab.yaml --key ~/knight-lab/operator.key
knight evidence migrate lab-001 --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"
# docs/quickstart.md:71 quickstart
knight doctor --role lanes --key ~/knight-lab/operator.key
# docs/quickstart.md:98 quickstart-ci
knight anchor init --print-only --pub ~/knight-lab/operator.pub --scope ~/knight-lab/lab.yaml | bash
# docs/quickstart.md:104 quickstart
knight anchor check
# docs/quickstart.md:120 quickstart-ci
knight tools install --accept-lock "$(knight tools lock-hash)"
# docs/quickstart.md:126 quickstart
knight lab up
knight lab status
# docs/quickstart.md:137 quickstart
knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call examples/calls/lab-scan.json --dry-run
# docs/quickstart.md:147 quickstart
knight run --scope ~/knight-lab/lab.yaml --pub ~/knight-lab/operator.pub --call examples/calls/lab-scan.json
# docs/quickstart.md:163 quickstart-ci
knight assets lab-001 r1 --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"
knight graph lab-001 --passphrase-fd 3 3<"$KNIGHT_PASSPHRASE_FILE"
knight audit verify lab-001
# docs/quickstart.md:179 quickstart
knight lab down
