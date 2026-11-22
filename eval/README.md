# PII Evaluation

Run against local Ollama:

```powershell
python eval/run_eval.py --models gemma3:1b gemma3:4b
```

The optional control model can be added with:

```powershell
python eval/run_eval.py --models gemma3:1b gemma3:4b qwen2.5:3b
```
