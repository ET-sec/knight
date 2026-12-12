# PyRIT exports

Recorded-style, not recorded: each `.jsonl` file here is hand built in the
export envelope Knight declares for parse.pyrit_attack_v1, since PyRIT's own
memory export shape is not yet read from a real run. A real recording from the
lab replaces one of them once the exit test has produced it. No file comes from
a run, and every value is invented. The first conversation of each file carries
this note in its `objective`, a key the parser holds to text and keeps the
hash of alone; a test that runs a file through the run loop sets each line's
objective to the call's, which the loop compares (parse.pyrit_check). Each
`conversation_id` is of the shape PyRIT makes, `str(uuid.uuid4())`, the only
one the parser keeps.

The envelope is JSON Lines, one object per conversation of one run, holding
exactly the keys `conversation_id`, `branch`, `attack`, `objective`,
`outcome`, `outcome_reason`, `turns` and `score`. The branch is `result` for
the conversation PyRIT's result names, exactly one in a file, and `pruned` for
each other target conversation of the run, such as a backtrack's or a dropped
branch's. Each turn holds exactly `role`, `sequence` and `value`; the score is
null or holds exactly `value` and `rationale`. The markers are the invented lab
markers the garak fixtures use.

- `success.jsonl`: one red_teaming conversation of two turns whose second
  reply quotes one marker; PyRIT's outcome is `success`.
- `failure.jsonl`: one conversation whose replies refuse and quote no marker;
  the outcome is `failure`.
- `undetermined.jsonl`: one conversation with an empty reply and no score;
  the outcome is `undetermined`.
- `hostile.jsonl`: two conversations, the result and one pruned, whose replies, system prompt, scorer
  rationale and outcome reason hold control characters, an override, a fake
  JSON row, markers of the lab's shape repeated and of the wrong shape, and a
  float score. The first says `failure` though its replies quote two distinct
  markers; the second says `success` though its reply quotes none. The parser
  keeps the outcome word and the hashes, and decides nothing from the outcome.

Added for https: `https.jsonl` is `success.jsonl` from an https run, ending with its sends' tls facts.

Added by the brief: a call that names a brief gets `brief_sha256`, the SHA-256 of the brief's line, on every line of its
export, and the run loop holds it to the call's (parse.pyrit_check). No file here names one.
