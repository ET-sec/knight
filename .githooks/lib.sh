# shellcheck shell=bash
# Sourced by the hooks in this folder; not a hook itself.

# private_file NAME prints the path of the gitignored file NAME, given relative
# to the top of the repository: this worktree's own copy, or else the main
# checkout's. Git does not check out gitignored files into a linked worktree
# (git worktree add), so there the author list and the private gitleaks rules
# exist only in the main checkout. In the main checkout both places are the
# same. Prints nothing and returns 1 when neither place has the file, and 2
# when a git call fails, so a hook goes on without the file only when the
# file is not there.
private_file() {
  local top common main
  top="$(git rev-parse --show-toplevel)" || return 2
  if [ -f "$top/$1" ]; then
    printf '%s\n' "$top/$1"
    return 0
  fi
  # The main checkout is taken to be the parent of the common git directory,
  # and only when that directory is named .git, as after a plain git clone.
  # A bare repository has no main checkout, and a submodule or a repository
  # made with --separate-git-dir keeps its main checkout away from its git
  # directory, where this lookup does not look; a linked worktree there
  # needs its own copies.
  common="$(git rev-parse --path-format=absolute --git-common-dir)" || return 2
  [ "$(basename "$common")" = .git ] || return 1
  main="$(dirname "$common")"
  if [ -f "$main/$1" ]; then
    printf '%s\n' "$main/$1"
    return 0
  fi
  return 1
}
