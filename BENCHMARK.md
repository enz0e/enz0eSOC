# enz0eSOC

Joseph Lewis • Local AI for security alert review

Can a smaller response make SSH triage faster without overstating the evidence?

Open [the live dashboard](https://enz0e.github.io/enz0eSOC/benchmark.html) or download [benchmark.html](benchmark.html) and open it locally in a browser. Switch between runs, compare metrics and expand the alert evidence. All data is static. No server access or API keys are needed.

## Case 001 — SSH authentication failures

A synthetic alert recorded 47 failures across three accounts in 60 seconds. Both runs suggested brute force. Neither established malicious intent. Before escalating, check the authentication method, scheduled jobs and subsequent successful logins. The model only advises a human reviewer.

| Qwen3.5 9B | Total seconds | Prompt seconds | Output tokens | Tokens/s |
|---|---:|---:|---:|---:|
| Baseline |94.99|34.77|3492|58.01|
| Short prompt with thinking disabled |10.02|0.14|333|56.67|

Observed latency fell 89.5% while generation throughput fell slightly. Each setup ran once. Prompt wording, output limits and runtime state may all affect these results. The optimized run used temperature 0.1, a 400-token output cap and 4096 context.

## Next experiment

With both models installed in local Ollama, run `python3 benchmark.py`. This new comparison uses the same prompt and settings for both models. It prints one JSON record per model. Separate cold starts from repeated warm runs and review answer quality before choosing a model. The dashboard displays the original measurements only.

## Original scope

Implemented — standalone dashboard and local benchmark client.

Planned — sanitized Suricata case studies, Wazuh endpoint monitoring and analyst review workflow. Keep raw events, private network details, credentials and automated actions outside the public site.
