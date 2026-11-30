# SHIELD - Multi-Agent Cyber Defense Army

**5 Agents. No Frameworks. Pure Python. Bus + State Machine + MITRE Mapping. Inspired by Cortex XDR.**

SHIELD is a from-scratch multi-agent security analysis system. There is no LangChain, no CrewAI, no agent framework: just Python, `threading`, `sqlite3`, `socket`, `requests` and FastAPI. The message bus, the per-agent state machine, the watchdog, the correlation engine and the memory layers are all written by hand in a few hundred lines each, so you can read how a multi-agent system actually works at the low level.

![SHIELD dashboard](docs/dashboard.png)

> **Not a replacement for an XDR.** SHIELD is a learning and portfolio project that shows how the pieces inside such a system fit together. It does not detect real attacks in production.

## Safety guard (deliberate design decision)

An agent that port-scans and fires SQLi payloads is a hacking tool if you point it at the wrong host. So SHIELD refuses by default:

* Every active tool (`port_scan`, `sql_test`, `find_hidden_files`, `get_subdomains`, `check_headers`) calls `core.guard.require_authorized()` **before any network I/O**.
* Allowed by default: `localhost`, `127.0.0.0/8`, `::1` and RFC1918 (`10/8`, `172.16/12`, `192.168/16`). Hostnames are resolved and every address must be private.
* Anything else raises `UnauthorizedTargetError` (HTTP 403 from the API) unless the caller passes an explicit confirmation: `"authorized": true` in the API body, or `authorized=True` in Python. Only set it for systems you own or have written permission to test.
* The default target is a deliberately vulnerable demo app that SHIELD starts itself on `127.0.0.1:8081`, so the whole project runs end to end offline.
* `sql_test` is read-only by design: quote breakers and tautologies only, no `UNION`, no stacked queries, no time-based payloads, capped at 12 requests.

The Sentinel's log telemetry is **simulated** (clearly labelled in the code). Its detection logic is real and runs on any log lines in the same format.

## Architecture

```
                         POST /scan   GET /status   GET /report   GET /dashboard
                                   |                     ^
                              +----v---------------------+----+
                              |        FastAPI  (main.py)     |
                              +----+--------------------------+
                                   | SCAN_REQUEST(start)
   +-------------------------------v--------------------------------------+
   |                         MESSAGE BUS  (core/bus.py)                   |
   |   publish() / subscribe() / history()   in-memory  |  Redis Pub/Sub  |
   +--^-------^--------^---------^----------^-----------------------------+
      |       |        |         |          |           every agent talks ONLY here
  +---+--+ +--+----+ +-+------+ +-+-----+ +--+----------------------------+
  |SCOUT | |SENTINEL| |ANALYST | | FIXER | |         COMMANDER            |
  |ports | |brute   | |risk 1-10| |fixes  | | state machine per agent      |
  |hdrs  | |force   | |MITRE   | |report | | watchdog (30s -> restart)    |
  |files | |SQLi    | |memory  | |  .md  | | correlation engine (5 min)   |
  |SQLi  | |logs    | |        | |       | | MITRE incident mapping       |
  +--+---+ +---+----+ +---^----+ +---^---+ +--------------+---------------+
     |         |          |          |                    |
     +---------+--VULN_FOUND         |                    +--> final report
               scout/sentinel ----> analyst --ANALYSIS_DONE--> fixer --> commander

  MEMORY (core/memory.py):  short-term dict  |  long-term SQLite  |  episodic "REAPPEARED"
```

**Message flow of one scan**

1. `POST /scan` creates a session (own bus, five agents) and sends `SCAN_REQUEST(start)` to the Commander.
2. The Commander tasks Scout and Sentinel with `SCAN_REQUEST(scan)`.
3. Scout and Sentinel publish one `VULN_FOUND` per finding to the Analyst. The Commander taps the bus and correlates in real time.
4. When both report done, the Commander sends `SCAN_REQUEST(analyze)` to the Analyst.
5. Analyst scores and maps MITRE, then sends `ANALYSIS_DONE` to the Fixer. Fixer adds remediation plus a markdown report and sends `ANALYSIS_DONE` to the Commander.
6. The Commander builds the final report and broadcasts `ALERT(SCAN_COMPLETE)`; every agent goes to `DONE`.

### The pieces

| Piece | File | What it does |
|---|---|---|
| Message bus | `core/bus.py` | `Message{id, timestamp, from_agent, to_agent, type, payload, severity}`, validated (type enum, severity 1-10). Direct and broadcast delivery, history, read-only taps. `RedisBus` implements the same interface over Redis Pub/Sub. |
| State machine | `core/models.py`, `agents/base.py` | `IDLE -> SCANNING -> ANALYZING -> REPORTING -> WAITING -> DONE`. Illegal jumps raise `InvalidTransition`. |
| Commander | `core/commander.py` | Tracks all agent states; **watchdog** restarts an agent stuck in one active state for more than 30 s (a generation counter orphans the hung thread, and the in-flight message is re-delivered); **correlation engine** merges Scout open port + Sentinel brute force on the same target within 5 min into ONE incident at severity +2; maps every incident to MITRE ATT&CK. |
| Memory | `core/memory.py` | Short-term session dict, long-term SQLite of every vulnerability, episodic recall that reports `This vulnerability REAPPEARED`. |
| Agents | `agents/` | `BaseAgent` (`run`, `send_message`, `receive_message`, `think`, `act`), `scout`, `sentinel`, `analyst`, `fixer`. |
| Tools | `tools/` | `port_scan` (top 20 ports), `header_check` (CSP, X-Frame-Options, ...), `sql_test`, plus `hidden_files` and `subdomains`. |
| Guard | `core/guard.py` | Target authorization described above. |

**Risk score** (Analyst): `risk = round(severity x exploitability x exposure)`, clamped to 1-10, where exploitability and exposure are per-category multipliers between 0.6 and 1.0. Dashboard colours: red 9-10, orange 7-8, yellow 4-6, green 1-3.

**MITRE mapping** (`core/mitre.py`): T1046 Network Service Discovery, T1110 Brute Force, T1190 Exploit Public-Facing Application, T1189 Drive-by Compromise, T1083 File and Directory Discovery, T1552.001 Credentials In Files, T1590.002 DNS.

## How to run

```bash
git clone https://github.com/ahmedpdf445-stack/shield-multi-agent.git
cd shield-multi-agent
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

Open <http://127.0.0.1:8000/dashboard> and press **LAUNCH SCAN**. A scan takes about 20 seconds (agents are paced on purpose so you can watch the state machine move).

```bash
# or drive it with curl
curl -s -XPOST localhost:8000/scan -H 'content-type: application/json' -d '{}'
curl -s localhost:8000/scan/<scan_id>/status
curl -s localhost:8000/scan/<scan_id>/report
# the guard in action: HTTP 403
curl -s -XPOST localhost:8000/scan -H 'content-type: application/json' -d '{"target":"http://8.8.8.8"}'
```

Run the tests (stdlib `unittest`, no extra deps): `python -m unittest discover -s tests -t .`

Environment variables: `SHIELD_PORT` (8000), `SHIELD_DEMO_PORT` (8081), `SHIELD_STEP_DELAY` (0.6 s pacing), `SHIELD_STUCK_SECONDS` (30), `SHIELD_BUS=redis` + `REDIS_URL` (uses `RedisBus`, needs `pip install redis`; not covered by the tests).

## Example output

A scan of the built-in demo target (full file: [`docs/example_report.json`](docs/example_report.json)):

```
POST /scan  -> 202 {"scan_id":"698416ba","target":"http://127.0.0.1:8081","status_url":"/scan/698416ba/status"}

GET /scan/698416ba/report -> 200
  summary: 12 vulnerabilities, 10 incidents (1 correlated), max risk 9
  bus: 22 messages {VULN_FOUND: 13, SCAN_REQUEST: 4, ALERT: 3, ANALYSIS_DONE: 2}

  INC  SEV  INCIDENT                                                      MITRE
  9    9    Exposed file /.env                                            T1552.001
  9    9    SQL injection in /search (param q)                            T1190
  9    9    Correlated: exposed service + brute force against 127.0.0.1   T1110 + T1046
  8    8    Exposed file /.git/HEAD                                       T1083
  ...
  Memory on a repeat scan: "This vulnerability REAPPEARED (first seen 2026-11-30T17:05:07, seen in 1 earlier scan(s))"
```

## Design notes and honest limits

* Agents are threads, not processes. The bus interface would allow processes behind Redis, but only the in-memory bus is tested.
* The watchdog restarts agents in `SCANNING`, `ANALYZING` or `REPORTING` only. `IDLE`, `WAITING` and `DONE` are legitimate resting states. A Python thread cannot be killed, so a hung thread is orphaned and discarded rather than terminated.
* `REAPPEARED` means "seen in an earlier scan"; the project does not track whether it was fixed in between.
* Sentinel telemetry is simulated. Scout and the tools are real but only run against in-scope targets by default.

## License

MIT, see [LICENSE](LICENSE).
