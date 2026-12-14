# Demo Data

These prompts contain only fictitious test data.

- `pii-prompt.txt`: full demo with both kinds of data: identifiers for the
  pattern detectors (PAN, Aadhaar, bank account) and a name, address and date
  of birth for the local AI check (on-device GLiNER with the default `tiered`
  engine).
- `clean-prompt.txt`: clean control prompt to demonstrate a no-finding result.
- `fallback-prompt.txt`: a short prompt with a name and address plus a PAN and
  Aadhaar. There is no regex-only fallback any more: if the local AI check
  cannot run (a missing GLiNER or MiniLM model, or Ollama stopped when the host
  uses the `llm` engine), the prompt is held and the console shows `AI check
  unavailable` instead of being sent with only the patterns applied. Stopping
  Ollama has no effect with the default `tiered` engine. Use this prompt to
  show that hold, or with the AI check running to show both kinds of finding.
- `scan-pii.ps1`: sends a text straight to a local Ollama model
  (`gemma3:4b` at `http://127.0.0.1:11434` by default) and prints the entities
  it finds. It needs Ollama running and does not go through the extension or
  the host.
