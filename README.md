# ReconMind

**An AI guided cybersecurity assistant for Linux. It scans networks and source code with real security tools, explains the results in plain language, maps network findings to MITRE ATT&CK, and includes an AI agent called MORVAIN-X0 that never runs a check without your approval.**

ReconMind is my CSI 4130/5130 Artificial Intelligence course project at Oakland University (Fall 2026).

| | |
| --- | --- |
| **Presentation video** | [Watch on YouTube](https://youtu.be/elbsSiDAutk) |
| **Final report** | [ReconMind_Report.pdf](ReconMind_Report.pdf) |
| **Author** | Jaylen Terry |

---

## What ReconMind does

ReconMind gives you three ways to scan. Every scan ends in one saved report.

1. **Network scan.** You choose an authorized lab host (or a list of up to 8 hosts) and the checks to run. ReconMind runs up to eight checks, each using a real tool.
2. **Agent scan.** MORVAIN-X0 maps the target, writes a short brief, and proposes the next checks with a reason for each. Nothing runs until you approve the plan. While a plan waits, you can ask MORVAIN-X0 questions about it.
3. **Code scan.** Semgrep and Bandit read a source file or folder and report each problem's file, line, severity, and CWE ID. The code is only read, never run.

From any report you can ask questions about it, export it as Markdown or PDF, open the raw tool evidence, or write your own analyst report next to it.

### The eight network checks

| Check | Tool | What it does |
| --- | --- | --- |
| Surface Map | nmap | Finds open ports and the service and version on each one |
| Exploit Hunt | searchsploit | Matches service versions to public exploits in Exploit-DB |
| CVE Intel | NVD API | Looks up known CVEs for each product |
| Web Fingerprint | httpx | Identifies the technology behind each web port |
| Hidden Paths | ffuf | Searches web ports for hidden files and folders |
| Vuln Probe | nuclei | Runs safe vulnerability templates against web ports |
| Crypto Check | testssl.sh | Checks the encryption setup on TLS ports |
| SMB Recon | enum4linux-ng | Checks Windows file sharing anonymously |

## How the AI works

ReconMind has three AI parts, and only the tools create findings.

1. **A language model** (OpenRouter in the cloud, or Ollama on your own computer) writes the report summary, plans MORVAIN-X0's steps, answers questions, and explains code findings. It can only read stored results. It cannot run a tool or reach the network.
2. **A fine tuned SciBERT model** tags each network finding with the MITRE ATT&CK techniques it matches. It runs offline on a normal CPU and counts a technique only at a confidence of 0.85 or higher. It is used for network scans only; code findings use CWE IDs.
3. **Plain code checks, with no AI.** Nine fixed rules flag risky services (such as an open root shell or Telnet). Every CVE, Exploit-DB, ATT&CK, and CWE ID the AI writes is checked against the tool results and MITRE's official data, and anything that cannot be confirmed is marked or removed.

## Requirements

* Ubuntu, Debian, or Kali Linux with a desktop (ReconMind is a desktop app with its own window)
* Python 3.10 or newer
* About 8 GB of RAM (the ATT&CK model uses 1 to 2 GB when it loads)
* An API key for OpenRouter, or Ollama installed locally, for the AI features
* Optional: a free NVD API key, which makes CVE Intel faster

Windows and macOS are not supported yet.

## Install

```bash
git clone https://github.com/r00tSud0/ReconMind.git ~/ReconMind
cd ~/ReconMind && ./install.sh
```

The installer asks once, then sets up ReconMind's own Python environment (`.venv`), the nine security tools at pinned versions (release downloads are checked against their SHA-256), the fine tuned ATT&CK model, an app menu entry, and a `reconmind` command. Installing never scans anything.

* Running `./install.sh` again repairs anything missing. Inside the app, **System**, then **Setup**, then **Install or repair** does the same.
* `./uninstall.sh` removes the menu entry, the command, and `.venv`.

## First run

1. Open a new terminal and run:
   ```bash
   reconmind
   ```
   ReconMind opens in its own window. If it says it could not open its desktop window, run `./install.sh` again.
2. Click **System** in the left menu. Under **System check**, every tool should show **Ready**.
3. Under **Settings**, choose your **AI provider**, enter the **Model** and your **AI API key**, and add an **NVD API key** if you have one. Click **Test connection**, then **Save settings**.

**Model tip:** use a model that answers directly, such as `meta-llama/llama-3.3-70b-instruct` on OpenRouter. Reasoning models often spend their whole answer budget thinking and return no plan, and busy free models can time out. When that happens, MORVAIN-X0 falls back to a rule based plan and tells you.

## Using ReconMind

**Agent scan with MORVAIN-X0**

1. Click **MORVAIN-X0**, type a lab target in **Lab target (IPv4)**, choose the ports, and click **Start agent scan**.
2. Read the brief and the plan. Click **Tell me more** on any step, or ask a question in **Ask MORVAIN-X0**.
3. Untick any step you want to skip, then click **Approve plan**. You can also choose **Let me redirect** or **Finish with what we have**.
4. When it finishes, click **Open report**.

**Network scan**

1. Click **New scan**, choose **One host** or **Host list**, and enter the target.
2. Pick a preset (Quick, Standard, Full) or choose the checks yourself, then click **Start scan**.
3. Watch progress in **Live run**, then open the report.

**Code scan**

1. Click **New scan**, then **Source code**.
2. Enter a file or folder path, for example `~/ReconMind/examples/vulnerable_python`.
3. Turn **AI analysis** on if you want explanations and fixes, then click **Start scan**.

Reports are saved under `reports/<run>/` as `report.md`, `scan.json`, and `evidence.json`. ReconMind does not use a database.

## Safety

ReconMind is for authorized testing only. Every target passes an authorization gate before any tool runs:

1. It must be a valid IP address.
2. It must not be on the deny list (always blocked: `10.0.3.0/24`).
3. It must be a private address. Public internet addresses are always refused.
4. It must be inside an allowed lab network: `10.10.1.0/24`, `10.10.2.0/24`, `192.168.100.0/24`, or `192.168.56.0/24`.

The allowed networks are fixed in `reconmind/core/config.py`, and the app cannot change them. Every allow or deny decision is logged. Letting users add their own authorized networks is shown in the app as a disabled future component.

Only scan systems you own or have written permission to test. Scanning without permission is illegal.

## Run the tests

```bash
cd ~/ReconMind
.venv/bin/python -m unittest discover -s tests
for f in tests/*.mjs; do node "$f"; done
```

There are 1,191 Python tests and 6 interface tests. They run offline with no API key and no network.

## Evaluation of the ATT&CK mapper

I compared the fine tuned SciBERT mapper with a prompted LLM (Nemotron 3 Ultra, free, through OpenRouter) on two tests. Full details are in the report.

| Test | Mapper F1 | Prompted LLM F1 |
| --- | --- | --- |
| TRAM test set (1,562 threat report sentences) | **0.655** (precision 0.769) | 0.593 (precision 0.541) |
| ReconMind exam (32 real scan findings, 49 labels) | 0.148 (precision 0.800) | **0.355** (precision 0.846) |

The mapper is more precise on threat reports but misses most techniques on real scan findings, because most of its training text reads like threat reports. That is why ReconMind combines fixed rules, the mapper, and code checks instead of trusting one model.

The training data, scripts, notebooks, and saved metrics are in [`evaluation/`](evaluation/). See [`evaluation/README.md`](evaluation/README.md) to reproduce the results. Nothing under `reconmind/` imports from `evaluation/`.

## Project layout

```
reconmind/
  agent/      MORVAIN-X0, the LLM adapter, prompts, read only analyst tools
  ai/         ATT&CK mapper and mapping
  code/       code scan (Semgrep, Bandit) and AI explanations
  core/       authorization gate, config, scan plan, pipeline, output checks
  tools/      one module per security tool, plus the risky service rules
  web/        local engine (FastAPI) and the desktop interface
  setup/      installer and repair logic
  data/       MITRE ATT&CK technique list
evaluation/   mapper training and testing (not used by the app)
examples/     sample vulnerable code for the code scan
tests/        Python and interface tests
install.sh    installer
uninstall.sh  uninstaller
```

## Limitations

* The ATT&CK mapper misses most techniques on real scan findings.
* The evaluation exam is small (32 findings, mostly from one Metasploitable 2 machine).
* Free AI models can be slow or rate limited.
* The code scan covers 8 languages and only reports what Semgrep and Bandit find.
* Linux only, and no malware file scanning yet.

## Future work

* Label real scan findings, retrain the mapper on SecureBERT 2.0, and keep it only if it wins both tests.
* A stronger code scanner: more languages and rules, ATT&CK mapping for code findings, and rescanning each suggested fix.
* Malware file scanning, starting with capa and EMBER2024.
* User managed authorized networks with a permission check.
* Windows and macOS versions, and more AI agents that work together.

## Citations and acknowledgements

**Research and data**

* Deng, G., et al. (2024). PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing. USENIX Security 2024. https://www.usenix.org/conference/usenixsecurity24/presentation/deng
* Li, Z., Dutta, S., and Naik, M. (2025). IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities. ICLR 2025. https://arxiv.org/abs/2405.17238
* Strom, B. E., et al. (2018, revised 2020). MITRE ATT&CK: Design and Philosophy. The MITRE Corporation. https://attack.mitre.org
* MITRE Center for Threat-Informed Defense. Threat Report ATT&CK Mapper (TRAM). https://github.com/center-for-threat-informed-defense/tram
* MITRE Center for Threat-Informed Defense. (2021). Mapping ATT&CK to CVE for Impact. https://ctid.mitre.org/projects/mapping-attck-to-cve-for-impact/
* Beltagy, I., Lo, K., and Cohan, A. (2019). SciBERT: A Pretrained Language Model for Scientific Text. EMNLP-IJCNLP 2019. https://aclanthology.org/D19-1371/
* Rani, N., et al. (2024). TTPXHunter: Actionable Threat Intelligence Extraction as TTPs from Finished Cyber Threat Reports. Digital Threats: Research and Practice. https://arxiv.org/abs/2403.03267
* Aghaei, E., et al. (2023). SecureBERT: A Domain-Specific Language Model for Cybersecurity. SecureComm 2022 Proceedings. https://arxiv.org/abs/2204.02685
* Aghaei, E., et al. (2025). SecureBERT 2.0: Advanced Language Model for Cybersecurity Intelligence. https://arxiv.org/abs/2510.00240
* Grigorescu, O., et al. (2022). CVE2ATT&CK: BERT-Based Mapping of CVEs to MITRE ATT&CK Techniques. Algorithms, 15(9), 314. https://www.mdpi.com/1999-4893/15/9/314
* Abdeen, B., et al. (2023). SMET: Semantic Mapping of CVE to ATT&CK and Its Application to Cybersecurity. DBSec 2023. https://csrc.nist.gov/pubs/conference/2023/07/12/smet-semantic-mapping-of-cve-to-attck-and-its-appl/final
* Fayyazi, R., Taghdimi, R., and Yang, S. J. (2024). Advancing TTP Analysis: Harnessing the Power of Large Language Models with Retrieval Augmented Generation. https://arxiv.org/abs/2401.00280
* OffSec. Exploit Database. https://www.exploit-db.com
* CVE Program. CVE List. https://github.com/CVEProject/cvelistV5
* NIST. National Vulnerability Database. https://nvd.nist.gov

**Software**

nmap, searchsploit, httpx and nuclei (ProjectDiscovery), ffuf, testssl.sh, enum4linux-ng, Semgrep, Bandit, Python, FastAPI, Uvicorn, pywebview, PyTorch, Hugging Face Transformers, Google Colab, OpenRouter, and Ollama. Metasploitable 2 by Rapid7 was the lab target.

**AI tools used**

I used Claude (Anthropic), through claude.ai and Claude Code, to help write and debug code. I reviewed, tested, and edited everything it produced, and every result reported here comes from code I ran. Nemotron 3 Ultra (NVIDIA), free through OpenRouter, was the prompted LLM baseline in the evaluation. Inside ReconMind, the user chooses the language model.

**Acknowledgements**

Thank you to MITRE and the Center for Threat-Informed Defense for making ATT&CK, TRAM, and the CVE mappings freely available, and to the developers of the open source tools ReconMind is built on.
