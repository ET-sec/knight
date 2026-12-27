# The knowledge base

This folder is Knight's knowledge base for milestone M7, the reverse engineering lane. It holds one file per Common Weakness Enumeration (CWE) class, `config/kb/cwe-<number>.yaml`. `src/knight/kb.py` is the only reader, and `config/schemas/kb.schema.json` describes one entry.

Later commits rank sink candidates in a binary by the exact ids here. Nothing here runs.

## The keys

Every entry holds exactly these keys, each one required:

| Key | What it means |
|---|---|
| `format` | The entry's format, `knight-kb/1`. |
| `id` | `kb-cwe-<number>`: `kb-` and the file name without `.yaml`. |
| `cwe` | The class's number, the one its id ends in. |
| `title` | The class's name: at most 64 letters, digits, spaces, commas, parentheses and hyphens. |
| `class` | The class as one lower case word, joined by underscores. |
| `sink_imports` | The import names of the class's sinks: 1 to 32 distinct names, each a C identifier of at most 64 characters. |
| `oracle_id` | The id of the oracle that would judge a finding of this class. |
| `policy_id` | The id of the policy an analysis of this class runs under. |
| `harness_template_id` | The id of the harness template a finding of this class would be driven through. |
| `build_recipe_id` | The id of the recipe a target of this class would be built with. |

## The ids are names

The four ids at the end of an entry are names only. No M7 code runs them, loads a file by them or imports a module they name. They are lower case letters, digits and hyphens, at most 64 characters.

## What never belongs here

No exploit code belongs here: no payload, no proof of concept, no shell command and no script. An entry holds data and a title, nothing that runs and no prose beyond the title. The reader refuses any key it does not know, so a field for such text cannot be added.

## A new class

A new class is a new file, `config/kb/cwe-<number>.yaml`, plus a test row for it in `tests/test_kb.py`.
