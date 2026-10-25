# shellcheck shell=bash
# Sourced by the hooks in this folder; not a hook itself.

# private_file NAME prints the path of the gitignored file NAME, given relative
# to the top of the repository: this worktree's own copy, or else the main
# checkout's. Git does not check out gitignored files into a linked worktree
# (git worktree add), so there the author list and the private gitleaks rules
# exist only in the main checkout. In the main checkout both places are the
# same. Prints nothing and returns 1 when neither place has the file.
private_file() {
  local top common main
  top="$(git rev-parse --show-toplevel)" || return 1
  if [ -f "$top/$1" ]; then
    printf '%s\n' "$top/$1"
    return 0
  fi
  # The main checkout holds the repository's common git directory, named .git.
  # In a bare repository or a submodule that directory has another name and
  # there is no main checkout to read.
  common="$(git rev-parse --path-format=absolute --git-common-dir)" || return 1
  [ "$(basename "$common")" = .git ] || return 1
  main="$(dirname "$common")"
  if [ -f "$main/$1" ]; then
    printf '%s\n' "$main/$1"
    return 0
  fi
  return 1
}
