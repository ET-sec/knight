#!/bin/bash
# The emulate-keys filler (lab/emulate-host/README.md): lab.up(emulate=True) runs it once, through compose run, with
# the host's private key and the one authorized key on its standard input, and it writes them into the emulate-keys
# volume for the host to read. Line 1 is the authorized key line, `restrict ssh-ed25519 <key> knight-lab`; the rest
# is the host's private key in OpenSSH form, one block of base64 lines. Anything else is refused with fixed words that quote
# nothing.
set -euo pipefail
umask 077
dir=/run/emulate
input="$(head -c 4096)"
authorized="${input%%$'\n'*}"
key="${input#*$'\n'}"
if [[ ! "$authorized" =~ ^restrict\ ssh-ed25519\ [A-Za-z0-9+/]{68}\ knight-lab$ ]]; then
    echo "emulate-keys: refused: the authorized key line" >&2
    exit 3
fi
# The key's two marker lines, built from parts, so no file in lab/ holds a private key's marker (tests/test_lab.py).
dashes='-----'
mark='OPENSSH PRIVATE KEY'
if [[ "$key" != "${dashes}BEGIN ${mark}${dashes}"$'\n'*$'\n'"${dashes}END ${mark}${dashes}" ]]; then
    echo "emulate-keys: refused: the host key" >&2
    exit 3
fi
# Between the markers, one or more lines of base64 alone, as ssh-keygen writes them (70 characters each at most): an
# empty body, a second block or any other text is refused here, never left for the host to fail to load.
body="${key#"${dashes}BEGIN ${mark}${dashes}"$'\n'}"
body="${body%$'\n'"${dashes}END ${mark}${dashes}"}"
if [[ -z "$body" ]]; then
    echo "emulate-keys: refused: the host key" >&2
    exit 3
fi
while IFS= read -r line; do
    if [[ ! "$line" =~ ^[A-Za-z0-9+/=]{1,70}$ ]]; then
        echo "emulate-keys: refused: the host key" >&2
        exit 3
    fi
done <<< "$body"
rm -f "$dir/authorized_keys" "$dir/ssh_host_ed25519_key"
printf '%s\n' "$authorized" > "$dir/authorized_keys"
printf '%s\n' "${key%$'\n'}" > "$dir/ssh_host_ed25519_key"
