# Demo Data

These prompts and files contain only fictitious test data. The PAN
`ABCPE1234F` and Aadhaar `2345 6789 0124` pass the shipped format and checksum
checks, so the pattern detectors catch them.

Under the default policies:

- `clean-prompt.txt`: a question a CA firm might ask (Section 44ADA). No
  finding; it sends straight away.
- `mask-prompt.txt`: a client reminder with a name, address, date of birth, PAN
  and mobile number, and no ID number. The first Enter holds it and cleans the
  box: the name, address and date of birth are replaced by the local AI check
  (on-device GLiNER with the default `tiered` engine), and the PAN and mobile
  number are removed. The second Enter sends the cleaned text.
- `block-prompt.txt`: a KYC request with an Aadhaar number and a PAN. Not sent:
  **National identity numbers** is `block` with override `never`, so the whole
  prompt is held even though the PAN on its own would only be removed.
- `pii-prompt.txt`: everything at once (name, address, date of birth, PAN,
  Aadhaar, bank account). It is held, because the Aadhaar and the bank account
  are blocked; use `mask-prompt.txt` to show masking.
- `fallback-prompt.txt`: a short prompt with a name and address plus a PAN and
  Aadhaar. There is no regex-only fallback any more: if the local AI check
  cannot run (a missing GLiNER or MiniLM model, or Ollama stopped when the host
  uses the `llm` engine), the prompt is held and the console shows `AI check
  unavailable` instead of being sent with only the patterns applied. Stopping
  Ollama has no effect with the default `tiered` engine. With the AI check
  running, the Aadhaar holds it as in `block-prompt.txt`.
- `client-intake-sample.txt`: a client intake note to attach on a supported
  site. With the default upload setting it goes in as a sanitized copy
  (`Uploaded a sanitized copy`), with the email, mobile and PAN masked.
- `scan-pii.ps1`: sends a text straight to a local Ollama model
  (`gemma3:4b` at `http://127.0.0.1:11434` by default) and prints the entities
  it finds. It needs Ollama running and does not go through the extension or
  the host.
