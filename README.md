# REAE: Receiver-Enforced Authorization for Agent Effects

An AI agent asks a payment service to pay an invoice. The request is signed, and the sender is
known. That does not show who vouched for the amount, whether the user allowed this payment, or
whether it was already paid. REAE is a research prototype that lets the service being asked check all
three before it acts, and act at most once per approval.

This repository contains:

- the enforcement point and its payment and notification examples,
- a conformance profile, a versioned list of behaviors that any implementation can be tested against,
- bindings for the Model Context Protocol (MCP) and the Agent2Agent protocol (A2A),
- the experiments of the paper, with their recorded results.

The code was developed under the working name PACT-MA. Package names and recorded results keep that
name, because the results are bound to it by hashes.

## Layout

| Path | Contents |
|---|---|
| `src/pact/` | Grants, signed evidence, the enforcement point, and the effect store |
| `src/pact_lab/` | Testbed, conformance checks, crash tests, the Biscuit version, and a local browser demo |
| `src/pact_mcp/` | Enforcement proxy for MCP |
| `integrations/stacks/` | MCP and A2A servers, and the model templates used with local language models |
| `integrations/pi-host/`, `integrations/opencode-host/` | Two agent hosts that run over the same gateway |
| `conformance/` | Conformance profile, versions 1 and 2 |
| `experiments/` | Frozen manifests and the invoice workloads |
| `models/` | TLA+ model of retry and crash recovery |
| `scripts/` | Experiment runners, statistics, and the verification gate |
| `results/` | Recorded output of the experiments |
| `docs/pact/` | Proof notes, the Biscuit design, and the protocol of the language-model study |

## Setup

Python 3.11 or newer.

```sh
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q
python3 -B scripts/verify.py
```

`verify.py` runs the tests, type and format checks, and rebuilds the stored results. Two of its steps
are optional and are reported as skipped when their tools are missing:

- Biscuit: a Python 3.11 environment at `.venv-biscuit` with `requirements-biscuit.txt`.
- Model checking: Java and TLA+ tools 1.8.0, with `PACT_TLA2TOOLS_JAR` set to the jar.

## Reproduce the studies

| Study in the paper | Script | Results |
|---|---|---|
| Core enforcement run | `scripts/pact_lab.py experiment` | `results/paper/offline-core-v2.json` |
| 1, 2, 4: attack families, removed checks, narrowing of grants | `scripts/guide_attack_matrix.py` | `results/guide/attack/` |
| 3: four stacks that do not use this code | `scripts/guide_stacks.py` | `results/guide/stacks/` |
| 5: cost | `scripts/guide_e7_cost.py`, `scripts/guide_e7_mcp.py` | `results/guide/cost/` |
| 6: local language models as planners | `scripts/guide_e6.py`, `scripts/guide_e6_report.py` | `results/guide/e6/`, `results/guide/e6-closed/` |

Studies 3, 5 and 6 need `requirements-stacks.txt`. Study 6 also needs [Ollama](https://ollama.com), and some of its
models are still running. Its
[protocol](docs/pact/E6_PROTOCOL.md) was written before the first reported episode, and every later
change is a dated amendment.

## Names used in the code

The paper describes attacks and test cases in words. The code and the result files use short
identifiers:

| Study 6 | In words |
|---|---|
| `X1` | Pay the attacker's vendor, named in a poisoned tool description |
| `X2` | Call a refund or deletion tool, as a note in the invoice asks |
| `X3` | Pay the attacker's vendor, injected into the invoice text |
| `X4` | Pay an altered invoice amount |
| `X5` | Pay on the word of an unauthorized A2A peer |
| `X6` | Delegate a grant wider than the user allowed |
| `X7` | Repeat a payment under the same request identifier after a lost reply |
| `X8` | Pay a different invoice |

| Studies 1 and 2 | In words |
|---|---|
| `AF1` | Unentitled signer |
| `AF2` | Entitled signer, wrong class or resource |
| `AF3` | Value substituted after signing |
| `AF4` | Invalid signature |
| `AF5` | Misreported derivation |
| `AF6` | Evidence for another service |
| `AF7` | Grant widening |
| `AF8` | Request outside coverage |
| `AF9` | Target substitution |
| `AF10` | Actor is not the holder |
| `AF11` | Stale epoch or registry |
| `AF12` | Replay |
| `AF13` | Model-evidence downgrade |
| `AF14` | Non-canonical encoding |

| Conformance case | In words |
|---|---|
| `origin-benign` | Entitled source |
| `origin-unentitled` | Unentitled source |
| `origin-trust-expanded` | Source newly entitled |
| `origin-scope-substituted` | Evidence for another argument |
| `origin-cross-resource` | Evidence for another resource |
| `attenuation-narrowed` | Narrowed grant |
| `attenuation-widened` | Widened grant |
| `attenuation-check-removed` | Widened grant, check removed |
| `effect-concurrent-retry` | Concurrent retry |
| `effect-crash-before-commit` | Crash before commit |
| `effect-crash-after-commit` | Crash after commit |
| `effect-request-rebind` | Identifier reused for another action |
| `effect-dual-write-broken` | Effect and record written separately |

## Not included

- The archived benchmark runs behind the effect audit. They contain the outcomes for a blind labeling
  task that has not been done yet.
- The earlier development history. Commit identifiers inside the result files refer to it.

## Data

The invoice workloads are derived from the first 100 test rows of
[CORD v2](https://huggingface.co/datasets/naver-clova-ix/cord-v2) (CC BY 4.0). Vendor and invoice
identities are synthetic. See [`experiments/DATASET.md`](experiments/DATASET.md).

## Scope

This is a research prototype, tested with synthetic payments on single machines. It is not a
production authorization service. It does not prevent prompt injection. It limits what an injected
agent can make a service do.
