"""Compare installed Ollama models locally using a fixed synthetic alert."""
import json
from urllib.request import urlopen

PROMPT = """Review 47 failed SSH logins in 60 seconds from synthetic 192.0.2.50
to Ubuntu Server accounts root, admin and ubuntu. No success observed in this sample.
In 150 words separate facts, hypotheses, severity, possible ATT&CK mapping,
benign explanations and verification steps. Avoid unsupported claims."""

def run(model):
    payload = dict(model=model, prompt=PROMPT, think=False, stream=False,
                   options=dict(temperature=0, num_ctx=4096, num_predict=400))
    with urlopen("http://127.0.0.1:11434/api/generate",
                 data=json.dumps(payload).encode(), timeout=300) as response:
        r = json.load(response)
    print(json.dumps(dict(model=model, seconds=r["total_duration"]/1e9,
                          load_seconds=r["load_duration"]/1e9,
                          tokens=r["eval_count"], finish=r.get("done_reason"),
                          answer=r["response"])))

if __name__ == "__main__":
    for name in ("qwen3:8b", "qwen3.5:9b"):
        run(name)
