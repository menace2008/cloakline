# Verified Open-Source Integration Targets

Every repository listed below was verified against live GitHub remotes (`git ls-remote`) and fits `cloakline`'s zero-dependency adoption model: libraries and frameworks that log HTTP traffic, LLM prompts, webhook payloads, task arguments, or exception contexts without wanting heavy transitive dependencies.

## Tier 1 — Logging, Observability & Structured Telemetry

| # | Repository | Category | Integration Surface | Priority |
| - | ---------- | -------- | ------------------- | -------- |
| 1 | [hynek/structlog](https://github.com/hynek/structlog) | Structured logging | Processor pipeline (`make_structlog_processor`) | P0 |
| 2 | [Delgan/loguru](https://github.com/Delgan/loguru) | Logging | Record patcher (`make_loguru_patcher`) & formatters | P0 |
| 3 | [getsentry/sentry-python](https://github.com/getsentry/sentry-python) | Error tracking | `before_send` event/breadcrumb scrubber | P0 |
| 4 | [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python) | Tracing / Telemetry | Span attribute & log record sanitizer | P0 |
| 5 | [Textualize/rich](https://github.com/Textualize/rich) | Terminal / Logging | `RichHandler` / traceback local-variable scrubbing | P1 |

## Tier 2 — AI / LLM SDKs & Agent Frameworks

| # | Repository | Category | Integration Surface | Priority |
| - | ---------- | -------- | ------------------- | -------- |
| 6 | [openai/openai-python](https://github.com/openai/openai-python) | LLM SDK | Request/response debug logging & prompt guardrails | P0 |
| 7 | [anthropics/anthropic-sdk-python](https://github.com/anthropics/anthropic-sdk-python) | LLM SDK | Message & tool-call payload sanitization | P0 |
| 8 | [langchain-ai/langchain](https://github.com/langchain-ai/langchain) | Agent framework | Callback/tracer prompt & tool-output redaction | P0 |
| 9 | [langchain-ai/langgraph](https://github.com/langchain-ai/langgraph) | Agent orchestration | Checkpoint state & trace event scrubbing | P1 |
| 10 | [run-llama/llama_index](https://github.com/run-llama/llama_index) | RAG framework | Document ingestion PII & callback log redaction | P0 |
| 11 | [pydantic/pydantic-ai](https://github.com/pydantic/pydantic-ai) | Agent SDK | Structured tool args & model trace sanitization | P0 |
| 12 | [BerriAI/litellm](https://github.com/BerriAI/litellm) | LLM gateway | Proxy request/response & callback log scrubbing | P0 |
| 13 | [crewAIInc/crewAI](https://github.com/crewAIInc/crewAI) | Multi-agent | Agent memory & verbose execution log redaction | P1 |
| 14 | [microsoft/autogen](https://github.com/microsoft/autogen) | Multi-agent | Inter-agent message & tool execution logs | P1 |
| 15 | [gradio-app/gradio](https://github.com/gradio-app/gradio) | AI UI | Flagged input logging & error traceback scrubbing | P2 |
| 16 | [streamlit/streamlit](https://github.com/streamlit/streamlit) | AI/Data UI | Session exception & debug telemetry scrubbing | P2 |

## Tier 3 — Web Frameworks, ASGI/WSGI Servers & HTTP Clients

| # | Repository | Category | Integration Surface | Priority |
| - | ---------- | -------- | ------------------- | -------- |
| 17 | [fastapi/fastapi](https://github.com/fastapi/fastapi) | Web / API | `CloaklineASGIMiddleware` & exception handler docs | P0 |
| 18 | [encode/starlette](https://github.com/encode/starlette) | ASGI toolkit | Middleware & debug error response scrubbing | P0 |
| 19 | [encode/httpx](https://github.com/encode/httpx) | HTTP client | Event hooks scrubbing URLs, headers & request logs | P0 |
| 20 | [psf/requests](https://github.com/psf/requests) | HTTP client | Session/debug hook URL & auth header redaction | P1 |
| 21 | [aio-libs/aiohttp](https://github.com/aio-libs/aiohttp) | Async HTTP | Client trace config & access log scrubbing | P1 |
| 22 | [urllib3/urllib3](https://github.com/urllib3/urllib3) | HTTP core | Debug log URL userinfo/query-param sanitization | P1 |
| 23 | [pallets/flask](https://github.com/pallets/flask) | WSGI web | `CloaklineWSGIMiddleware` & request logging | P0 |
| 24 | [django/django](https://github.com/django/django) | Web framework | `SafeExceptionReporterFilter` / logging filter | P1 |
| 25 | [encode/uvicorn](https://github.com/encode/uvicorn) | ASGI server | Access log URL query-param sanitization | P2 |

## Tier 4 — Workflow Orchestrators, Queues, Validation & CLIs

| # | Repository | Category | Integration Surface | Priority |
| - | ---------- | -------- | ------------------- | -------- |
| 26 | [celery/celery](https://github.com/celery/celery) | Task queue | Task argument/result logging & worker error scrubbing | P1 |
| 27 | [PrefectHQ/prefect](https://github.com/PrefectHQ/prefect) | Orchestration | Flow/task run log & block secret scrubbing | P1 |
| 28 | [dagster-io/dagster](https://github.com/dagster-io/dagster) | Data pipelines | Asset execution metadata & log sanitization | P1 |
| 29 | [apache/airflow](https://github.com/apache/airflow) | Orchestration | Custom `SecretsMasker` / task log filter | P1 |
| 30 | [pydantic/pydantic](https://github.com/pydantic/pydantic) | Data validation | `ValidationError` input-value redaction examples | P1 |
| 31 | [fastapi/typer](https://github.com/fastapi/typer) | CLI framework | Scrubbed CLI crash/debug output recipe | P2 |
| 32 | [pallets/click](https://github.com/pallets/click) | CLI framework | Scrubbed parameter echo & error logging | P2 |

## Tier 5 — Payment, Cloud & Messaging Webhook Ecosystems

| # | Repository | Category | Integration Surface | Priority |
| - | ---------- | -------- | ------------------- | -------- |
| 33 | [stripe/stripe-python](https://github.com/stripe/stripe-python) | Payments SDK | Webhook payload & API debug log scrubbing | P1 |
| 34 | [slackapi/python-slack-sdk](https://github.com/slackapi/python-slack-sdk) | Messaging SDK | Bot token, webhook URL & payload log filter | P1 |
| 35 | [python-telegram-bot/python-telegram-bot](https://github.com/python-telegram-bot/python-telegram-bot) | Bot SDK | Bot token URL & user PII log sanitization | P2 |
| 36 | [boto/boto3](https://github.com/boto/boto3) | Cloud SDK | Wire/debug log AWS credential & header scrubbing | P1 |

## Outreach & Adoption Principles

- Lead with **companion integration examples or optional extras** before proposing core dependencies.
- Emphasize `cloakline`'s **zero runtime dependencies**, **ReDoS safety**, and **PEP 561 typing**, which allow SDKs to adopt it without dependency conflicts.
- Always respect each upstream repository's contribution guidelines and issue-first workflow.
