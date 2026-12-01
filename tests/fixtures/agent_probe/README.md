# agent-probe fixtures

These files are hand-built, not recorded from a live platform. Each role file
(`n8n.jsonl`, `flowise.jsonl`, `langflow.jsonl`, `ollama.jsonl`,
`mcp-inspector.jsonl`, `mcp-endpoint.jsonl`) is the output agent-probe prints
against that role of the agents lab: its lines come from the `TABLES` in
`lab/agents/server.py` and carry exactly the probe's key set (`index`,
`status`, `content_type`, `challenge`, `body_sha256`, `body_length`,
`truncated`, `markers`, `version`). The lab test in
`tests/test_agent_probe.py` runs the probe against each role and holds its
parsed lines equal to the parsed lines of the role's file, so a change to the
lab tables or the probe that is not carried here fails that test.

`hostile.jsonl`, `malformed.jsonl` and `oversized.jsonl` are built by hand for
the parser's tests and match no lab role.
