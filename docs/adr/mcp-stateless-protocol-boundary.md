# ADR: MCP 2026-07-28 Stateless Protocol Boundary

- **Status:** Accepted (frozen contract for the stateless migration, plan
  `docs/plans/2026-08-15-002-refactor-mcp-stateless-standard-migration-plan.md`, U1 / GHST-1150)
- **Date:** 2026-08-15
- **Authority:** The MCP specification revision `2026-07-28`
  (modelcontextprotocol.io/specification/2026-07-28) is the sole normative
  authority for every row below. Implementation comments in
  `mcp/src/server.rs` cite spec sections and were used to *locate* the
  relevant rules, but they are **not** the authority; where a rule could not
  be grounded in a spec section actually read during this freeze, the row is
  marked **UNRESOLVED** rather than encoded from inference.

This ADR freezes three things: (1) the compliance matrix every later
conformance test maps back to, (2) the state-ownership inventory that defines
what "stateless" does and does not mean for a Layr0 agent, and (3) the
dual→modern migration decisions and the threat-model addendum for the
stateless surface.

Spec pages read for this freeze (2026-08-15): Base Protocol (`basic/index`),
Versioning and Compatibility (`basic/versioning`), Transports overview
(`basic/transports`), Streamable HTTP (`basic/transports/streamable-http`),
stdio (`basic/transports/stdio`).

---

## 1. Compliance matrix

Legend — **Applies:** HTTP / stdio / both. **Test:** a real test name in
`mcp/tests/mcp_conformance.rs` (`conf:`), a unit test in `mcp/src/server.rs`
(`unit:`), or `planned:<name>` using the plan's Requirements Traceability
names. A row whose *requirement* is settled but whose *coverage* is missing
is a gap, not UNRESOLVED; UNRESOLVED means the rule itself could not be
grounded in the spec text read.

### 1.1 Messages and JSON-RPC shape

| # | Requirement (normative) | Spec section | Applies | Test |
|---|---|---|---|---|
| M1 | All messages MUST follow JSON-RPC 2.0 and MUST be UTF-8 encoded. | Base Protocol §Messages; Transports §Messages | both | conf: `stdio_stdout_carries_only_jsonrpc_lines` (server side); **envelope shape enforced at U5** (GHST-1156): wrong/missing `jsonrpc`, missing/empty/non-string `method`, and non-object `params` are `-32600` before dispatch on both transports — conf: `http_jsonrpc_shape_matrix_is_deterministic_with_zero_dispatch`, `stdio_jsonrpc_shape_matrix_is_deterministic_with_zero_dispatch`; unit: `malformed_envelope_shapes_are_invalid_request_without_dispatch`. Server policy note: `params` must be a JSON object (MCP named-params shape); JSON-RPC's positional-array allowance is not served. |
| M2 | Requests MUST include a string or integer ID; the ID MUST NOT be `null`. | Base Protocol §Requests | both | **Fixed at U2** (GHST-1151): `"id": null` is rejected as an invalid request without dispatch, both eras, both transports. conf: `http_null_id_request_is_rejected_as_invalid`, `stdio_null_id_request_is_rejected_as_invalid`; unit: `explicit_null_id_is_rejected_as_invalid_request`. Illegal ID types (bool/float/object/array) closed at U5: conf shape-matrix tests (see M1); unit: `shape_rejection_echoes_only_legal_ids` (M5 id-echo rule). |
| M3 | Notifications MUST NOT include an ID; the receiver MUST NOT send a response to a notification. | Base Protocol §Notifications | both | conf: `http_notification_with_id_is_invalid_request`, `http_idless_notification_is_accepted_with_empty_body`, `stdio_idless_request_methods_error_and_notifications_stay_silent`; unit: `notifications_initialized_with_id_is_invalid_request` |
| M4 | Result responses MUST include a `resultType` field; `"complete"` = final content. Absent `resultType` is treated as `"complete"` by clients of pre-2026 servers (backward-compat allowance for legacy-era results). | Base Protocol §Result Responses / §ResultType | both | conf: `stdio_modern_tools_list_is_complete_with_envelope`; unit: `modern_tools_list_carries_result_type_and_server_info`, `legacy_tools_list_has_no_modern_envelope` |
| M5 | Error responses MUST include the request's ID (except when the ID could not be read from a malformed request) and an `error` with integer `code` + `message`. | Base Protocol §Error Responses | both | conf: `stdio_bogus_protocol_version_is_32022_with_supported_list`; unit: `unsupported_version_returns_32022_with_supported_list` |
| M6 | Codes `-32020..-32099` are reserved for the MCP spec; implementations MUST NOT emit undefined codes from that sub-range and MUST use defined codes (`-32020` HeaderMismatch, `-32021` MissingRequiredClientCapability, `-32022` UnsupportedProtocolVersion) only with their specified meanings. New codes MUST NOT be allocated in `-32000..-32019`. | Base Protocol §Error Codes | both | conf: `normative_must_matrix_has_named_coverage` (drives the rejection catalogue on both transports and audits every observed code: only `-32020`/`-32022` from the reserved range, no `-32021`, and only the frozen pre-policy `-32000` in the implementation range — see UNRESOLVED U-2) |
| M7 | Server MUST NOT emit retired codes `-32002` and `-32042`. | Base Protocol §Error Codes | both | conf: `normative_must_matrix_has_named_coverage` (retired codes asserted absent across the audited surface) |

### 1.2 Statelessness and per-request metadata

| # | Requirement | Spec section | Applies | Test |
|---|---|---|---|---|
| S1 | Servers MUST NOT rely on prior requests over the same connection to establish context (capabilities, protocol version, client identity); every request supplies this in `_meta`. | Base Protocol §Statelessness | both | conf: `stdio_modern_tools_list_is_complete_with_envelope` (fresh process per case), `modern_metadata_required_per_request` (same process/connection: a declared request grants nothing to the next), `client_metadata_never_becomes_shared_state` |
| S2 | `_meta` MUST carry `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` on every request; a request missing a required field is malformed and MUST be rejected with `-32602`; on HTTP the status MUST be `400 Bad Request`. | Base Protocol §`_meta` Per-request protocol fields | both | unit: `modern_request_without_client_capabilities_is_invalid_params` (body/code), `missing_client_capabilities_over_http_is_400_with_32602_body`. **Fixed at U2** (GHST-1151): HTTP status is 400. conf: `http_unsupported_and_mismatched_versions_fail_closed` |
| S3 | A server MUST NOT rely on capabilities the client did not declare; a needed-but-undeclared capability MUST produce `-32021` with `data.requiredCapabilities` (HTTP 400). | Base Protocol §`_meta` | both | Currently no tool requires a client capability, so no emission path exists. conf: `client_metadata_never_becomes_shared_state` and the `normative_must_matrix_has_named_coverage` code audit assert `-32021` never appears. |
| S4 | Servers SHOULD include `io.modelcontextprotocol/serverInfo` in every result's `_meta`; `clientInfo`/`serverInfo` are self-reported and SHOULD NOT drive behavior or security decisions. | Base Protocol §`_meta` Per-response protocol fields | both | unit: `modern_tools_list_carries_result_type_and_server_info`, `modern_meta_preserves_client_supplied_meta_keys` |
| S5 | State spanning multiple requests MUST be referenced by an explicit identifier the client passes on each request. | Base Protocol §Statelessness | both | Applies to the U4 idempotency keys and invoke request-IDs; idem: `mutating_and_consuming_tool_retry_matrix` |

### 1.3 Versioning and discovery

| # | Requirement | Spec section | Applies | Test |
|---|---|---|---|---|
| V1 | If the server does not implement the requested version it MUST respond with `UnsupportedProtocolVersionError` (`-32022`) listing supported versions. | Versioning §Protocol Version Negotiation | both | conf: `stdio_bogus_protocol_version_is_32022_with_supported_list`; unit: `unsupported_version_returns_32022_with_supported_list`, `unsupported_version_is_rejected_even_for_discover` |
| V2 | On HTTP, an unsupported requested version MUST be answered `400 Bad Request` (with the `-32022` body). | Streamable HTTP §Protocol Version Header | HTTP | **Fixed at U2** (GHST-1151). conf: `http_unsupported_and_mismatched_versions_fail_closed`; unit: `unsupported_version_over_http_is_400_with_32022_body` |
| V3 | Servers MUST implement `server/discover`; clients MAY call it before any other request. | Versioning §Protocol Version Negotiation | both | conf: `stdio_bare_discover_probe_reports_both_versions`, `http_bare_discover_probe_succeeds`; unit: `server_discover_returns_supported_versions_and_capabilities` |
| V4 | A dual-era server MAY serve both eras concurrently on one endpoint/process; a request carrying modern per-request `_meta` is served statelessly under this revision, and an `initialize` request selects legacy semantics under the negotiated legacy revision. | Versioning §Backward Compatibility, Compatibility Matrix | both | conf: `http_legacy_initialize_with_bearer_succeeds`, `stdio_legacy_initialize_has_no_modern_fields`, `stdio_legacy_tools_list_has_no_modern_fields`; unit: `legacy_initialize_is_byte_identical` |
| V5 | A modern-only server SHOULD name its supported protocol versions in any error it returns to `initialize`, on any transport (legacy clients have no fall-forward mechanism). | Versioning §Backward Compatibility | both | planned: `modern_only_server_rejects_legacy_surface` (U8) |
| V6 | The stdio probe is `server/discover` **with the client's preferred modern version set in `_meta`**; the three probe outcomes (DiscoverResult / recognized modern error / other) drive client fallback. | stdio §Backward Compatibility | stdio | conf: `stdio_bare_discover_probe_reports_both_versions` — but see UNRESOLVED U-1: the *bare* (no `_meta`) probe exemption is our extension, not spec text. |

### 1.4 Streamable HTTP transport

| # | Requirement | Spec section | Applies | Test |
|---|---|---|---|---|
| H1 | Server MUST provide a single MCP endpoint path supporting POST. | Streamable HTTP (intro) | HTTP | conf: whole HTTP suite drives `POST /mcp` |
| H2 | Server MUST validate `Origin` on all incoming connections; if present and invalid, MUST respond 403 Forbidden (body MAY be an id-less JSON-RPC error). | Streamable HTTP §Security & Endpoint | HTTP | conf: `http_untrusted_origin_is_forbidden`, `http_null_origin_is_forbidden`, `http_ipv6_loopback_origin_is_allowed`, `http_webhook_untrusted_origin_is_forbidden`, `http_webhook_without_origin_passes_the_origin_gate`; unit: `origin_*` family, `forbidden_origin_body_is_an_idless_jsonrpc_error` |
| H3 | Locally-running servers SHOULD bind only to localhost; servers SHOULD implement proper authentication for all connections. | Streamable HTTP §Security & Endpoint | HTTP | conf: `http_missing_bearer_is_unauthorized`, `http_recovers_from_invalid_api_token_file` |
| H4 | The body of a POST MUST be a single JSON-RPC request or notification (never a response; never a batch array). | Streamable HTTP §Sending Messages item 4 | HTTP | conf: `http_batch_array_body_is_invalid_request`, `http_string_body_is_invalid_request`; unit: `non_object_bodies_are_400_32600`. Concatenated/trailing-garbage/newline-delimited/empty/oversize/wrong-content-type bodies closed at U5 — conf: `http_single_message_atomic_rejection` (atomic, zero dispatch) |
| H5 | An accepted notification MUST get `202 Accepted` with no body; a notification the server cannot accept MUST get an HTTP error status (body MAY be an id-less JSON-RPC error). | Streamable HTTP §Sending Messages item 5 | HTTP | conf: `http_idless_notification_is_accepted_with_empty_body`, `http_idless_request_method_is_rejected_but_unknown_notification_is_202`; unit: `handle_mcp_notification_gets_202_with_empty_body`, `idless_unknown_notification_is_202_empty` |
| H6 | For a request body, the server MUST return `application/json` (single object) or `text/event-stream` (request-scoped SSE); the client MUST support both. This server chooses single-JSON for every request and opens no SSE streams. | Streamable HTTP §Sending Messages item 6, §Receiving Messages | HTTP | conf: every 200-path case parses a single JSON body |
| H7 | Unknown RPC method MUST be answered `404 Not Found` with a `-32601` JSON-RPC body (modern era; the rule arrived with this revision, so legacy traffic keeps 200 + error body). | Streamable HTTP §Protocol Version Header | HTTP | conf: `http_modern_unknown_method_is_404`, `http_legacy_unknown_method_is_200`; unit: `unknown_method_over_http_is_404_in_modern_era`, `legacy_unknown_method_over_http_stays_200_with_32601_body` |
| H8 | Every POST MUST include `MCP-Protocol-Version`, and it MUST match the body's `_meta` protocol version; mismatch MUST be rejected 400 + `-32020` HeaderMismatch. A server supporting pre-2025-06-18 clients MAY treat an absent header as `2025-03-26` traffic (this server does, during the dual window). | Streamable HTTP §Protocol Version Header, §Server Validation | HTTP | conf: `http_missing_protocol_version_header_is_rejected`, `http_unsupported_protocol_version_header_is_rejected`, `http_protocol_version_header_over_legacy_body_is_rejected`; unit: `protocol_version_header_*` family |
| H9 | `Mcp-Method` is REQUIRED on all requests and MUST match body `method`; `Mcp-Name` is REQUIRED on `tools/call` (also `resources/read`/`prompts/get`, which this server does not implement) and MUST match `params.name`. Missing/mismatched/malformed → 400 + `-32020`. | Streamable HTTP §Standard Request Headers, §Server Validation | HTTP | conf: `http_mcp_method_header_mismatch_is_rejected`; unit: `mcp_method_header_*`, `mcp_name_header_*` families |
| H10 | Values not safely representable as plain ASCII header values MUST be carried as `=?base64?{b64}?=` (markers lowercase, exact); servers MUST decode before comparing to the body; plain-ASCII values matching the sentinel pattern MUST also be encoded. | Streamable HTTP §Value Encoding | HTTP | conf: `http_sentinel_wrapped_plain_ascii_name_is_rejected`; unit: `mcp_name_header_accepts_base64_sentinel_encoding`, `mcp_name_header_malformed_base64_sentinel_is_400_32020`, `mcp_name_header_sentinel_decoding_to_invalid_utf8_is_400_32020`, `sentinel_is_required_only_for_values_that_cannot_ride_in_the_clear`, `decode_header_value_round_trips_values_that_need_the_sentinel` |
| H11 | Header names MUST compare case-insensitively; header values are case-sensitive. | Streamable HTTP §Case Sensitivity | HTTP | Covered structurally (axum lowercases names); unit: `headers_with` uses lowercase names |
| H12 | Servers processing the body MUST reject requests where header values do not match the corresponding body values, 400 + `-32020` (split-brain guard for intermediaries). Repeated metadata headers are rejected under the same rule. | Streamable HTTP §Server Validation | HTTP | conf: `http_duplicated_metadata_header_is_rejected`; unit: `duplicated_metadata_header_is_400_32020`, `malformed_protocol_version_and_method_header_values_are_400_32020`, `malformed_sentinel_in_protocol_version_header_is_400_32020` |
| H13 | GET or DELETE to the MCP endpoint SHOULD be answered `405 Method Not Allowed` (GET stream and session termination were removed with this revision). | Streamable HTTP §Earlier Streamable HTTP Revisions | HTTP | conf: `http_get_mcp_is_method_not_allowed`, `http_delete_mcp_is_method_not_allowed`; unit: `get_and_delete_on_mcp_endpoint_are_405` |
| H14 | An `Mcp-Session-Id` header SHOULD be ignored — session IDs are never minted or echoed; `Last-Event-ID` SHOULD be ignored — streams are not resumable. | Streamable HTTP §Earlier Streamable HTTP Revisions; §Receiving Messages ("Resumable SSE streams via `Last-Event-ID` are not supported.") | HTTP | unit: `session_id_and_last_event_id_headers_are_ignored_and_never_echoed`; conf: `obsolete_session_surface_never_selects_state` (binary-level, dual AND strict: success/error/notification paths, never echoed; GET/DELETE mutate nothing) |
| H15 | `x-mcp-header` / `Mcp-Param-{Name}` mirroring: servers MAY designate tool parameters for header mirroring; servers MUST reject recognized `Mcp-Param-*` values with invalid characters and MUST validate decoded values against the body. This server designates **no** `x-mcp-header` parameters, so no `Mcp-Param-*` header is recognized and unrecognized ones are forwarded/ignored per RFC 9110. | Streamable HTTP §Custom Headers from Tool Parameters | HTTP | N/A by construction (no `x-mcp-header` parameter annotations in `tools::tool_list()` `inputSchema`; MCP 2025-03-26 tool `annotations` are metadata-only hints); conf: `normative_must_matrix_has_named_coverage` asserts no `x-mcp-header` keys ship in `inputSchema` |
| H16 | Closing the request's SSE response stream MUST be treated as cancellation. | Streamable HTTP §Cancellation | HTTP | N/A by construction — this server never opens SSE response streams (H6), so there is no stream to close; a dropped plain-JSON connection has no cancellation semantics in the spec text read. |

### 1.5 stdio transport

| # | Requirement | Spec section | Applies | Test |
|---|---|---|---|---|
| T1 | Messages are newline-delimited, one JSON-RPC message per line, and MUST NOT contain embedded newlines. | stdio (intro) | stdio | conf: `stdio_stdout_carries_only_jsonrpc_lines`, `stdio_non_object_line_is_invalid_request` |
| T2 | The server MUST NOT write anything to stdout that is not a valid MCP message; stderr MAY carry logging. | stdio (intro) | stdio | conf: `stdio_stdout_carries_only_jsonrpc_lines` |
| T3 | The server MUST NOT write JSON-RPC requests to stdout (no server-initiated requests; MRTR replaces them). | stdio §Receiving Messages | stdio | conf: `stdio_stdout_carries_only_jsonrpc_lines` (every line is a response). Notifications are not requests; see T7. |
| T4 | Servers SHOULD exit promptly when stdin is closed / reads return EOF. | stdio §Shutdown | stdio | conf: every `stdio_exchange` case (harness drops stdin and `wait`s) |
| T5 | Client cancellation on stdio is `notifications/cancelled`; servers SHOULD stop work and MUST NOT send further messages for a cancelled request. | stdio §Cancellation; Transports §Cancellation | stdio | This server accepts the notification (id-less `notifications/*` → dropped silently) but performs no cancellation of in-flight tool work → recorded as accepted behavior for the dual window; conf: `stdio_lines_are_independent` asserts the notification produces no output and no state change. |
| T6 | Empty stdin lines: the server skips blank lines (`main.rs` `run_stdio`). The spec text read defines "one message per line" but does not address blank-line handling → documented server behavior, see UNRESOLVED U-3. | — | stdio | conf: `stdio_lines_are_independent` pins the documented empty-line skip as the ONLY tolerated deviation (malformed and non-object lines are answered with frozen errors and poison nothing) |
| T7 | With inbound notifications on (`layr0 mcp`, or `layr0-mcp --stdio --notify-inbound`), the server MAY write `notifications/message` between responses, but only after the client completed the 2025-03-26 handshake on that pipe, and only in dual mode. This is state of the legacy connection; modern requests neither depend on it (S1) nor enable it, because 2026-07-28 forbids log notifications a request did not opt into. Content is the sender DID and a count, never message text, and blocked peers are left out. One loop writes all of stdout, a whole line at a time (T1, T2). | 2025-03-26 Logging; 2026-07-28 Logging | stdio | unit (`transport/stdio.rs`): `notification_waits_for_the_handshake_and_carries_metadata_only`, `no_notification_without_a_legacy_handshake`, `blocked_peers_and_non_did_senders_are_never_announced`, `set_level_is_honoured_and_validated`, `responses_continue_while_the_agent_state_is_busy`; conf: `stdio_notify_inbound_adds_only_the_logging_capability` |

### 1.6 Dual-era classification (server policy rows under spec allowances)

These rows are server policy exercising spec MAY-allowances; they are frozen
here so dual-mode behavior is deliberate, not inferred.

| # | Policy (under which allowance) | Applies | Test |
|---|---|---|---|
| P1 | Era is classified once per request from `params._meta` (`classify_era`), never from connection state. Metadata-free ordinary requests classify Legacy **only during the dual window** (Versioning §Backward Compatibility MAY; Streamable HTTP absent-header MAY). Strict mode fails them closed (plan R10/R20). **Hardened at U5** (GHST-1156): a partial modern signal — `_meta` carrying any `io.modelcontextprotocol/*` key without a (string) protocol version, or a non-object `_meta` — classifies Modern and is rejected `-32602`, in BOTH modes; it never falls through to legacy. A `_meta` with only foreign keys (e.g. `io.layr0/idempotencyKey`) is not a modern signal. | both | unit: `classify_era_*` family, `partial_modern_meta_never_classifies_legacy`, `partial_modern_meta_is_rejected_not_served_as_legacy`; conf: `partial_modern_signal_never_downgrades`, `modern_metadata_required_per_request` |
| P2 | A body declaring `2025-03-26` **in modern `_meta`** is served as modern transport about a supported version (it used the per-request shape). | both | unit: `classify_era_treats_declared_legacy_version_as_modern_transport` |
| P3 | Partial/contradictory modern signals never fall through to legacy: header-present-over-legacy-body, and body-`_meta`-without-header, are `-32020`; body-declared unsupported version wins as `-32022` over `-32020`. | HTTP | conf: `http_protocol_version_header_over_legacy_body_is_rejected`; unit: `bogus_protocol_version_header_with_legacy_body_is_400_32020`, `unsupported_body_version_answers_32022_not_header_mismatch` |
| P4 | Id-less **request** methods (non-`notifications/*`) are rejected `-32600` without dispatch — a blind fire-and-forget path would let transport retries silently duplicate side effects. (Grounded transitively in M3 — only notifications may omit an id — plus S5/R13; the specific no-dispatch behavior is server policy.) | both | conf: `http_idless_request_method_is_rejected_but_unknown_notification_is_202`, `stdio_idless_request_methods_error_and_notifications_stay_silent`; unit: `idless_request_method_is_rejected_400_32600`, `idless_unknown_request_method_is_rejected_400_32600` |
| P5 | Legacy responses never drift into modern-era envelope fields: no `resultType`, no `_meta`, no cache fields; `initialize` carries only the MCP 2025-03-26 `protocolVersion`, `serverInfo`, `capabilities`, and `instructions` fields (matching the frozen fixture). One opt-in exception: with inbound notifications on, the `initialize` result on stdio also declares `logging: {}` (T7). | both | conf: `stdio_legacy_initialize_has_no_modern_fields`, `stdio_legacy_tools_list_has_no_modern_fields`; unit: `legacy_initialize_is_byte_identical`, `legacy_tools_list_has_no_modern_envelope`, `legacy_tools_call_with_no_transport_headers_is_unaffected`, `legacy_tools_list_has_no_cacheability_metadata` |

### 1.7 UNRESOLVED rules

Rules the implementation currently encodes (or the plan assumes) that could
**not** be grounded in the spec pages read during this freeze. Each must be
resolved against the spec/schema before the U5 conformance gate hardens them;
until then, tests may pin current behavior but must cite this section, and no
new behavior may be derived from them.

- **U-1 — Bare `server/discover` probe (no `_meta` at all).** The stdio
  backward-compat probe in the spec text read carries the client's preferred
  version **in `_meta`**; Base Protocol §`_meta` says the required fields
  MUST be on *every* request. The server's exemption — a `_meta`-free
  `server/discover` classifies Modern and skips the `clientCapabilities` and
  required-header rules — is a deliberate compatibility decision (§3, DEC-3)
  whose spec grounding is unconfirmed. Resolve against the
  `DiscoverRequest` schema; if the schema requires `_meta`, the bare-probe
  exemption stays as a documented dual-window extension and is re-examined
  at U8.
- **U-2 — `CacheableResult` (`ttlMs`, `cacheScope`).** `server.rs` stamps
  modern `tools/list` and `server/discover` results with
  `ttlMs`/`cacheScope: "public"` citing "2026-07-28 CacheableResult". None
  of the pages read define these fields. Resolve against the schema
  (`schema#cacheableresult` or equivalent) before relying on them; per plan
  R5, cache metadata survives only after the caller/DID/deployment/mode/
  version invariance review. Related: the `-32000` codes used for auth and
  Origin failures sit in the "legacy, pre-policy" sub-range whose use new
  implementations SHOULD avoid (M6) — re-decided at U2 (2026-08-15):
  **retained** for the dual window, since they predate the policy, live in
  the implementation-defined range (not the reserved `-32020..-32099`), and
  changing them would break deployed legacy clients mid-migration; revisit
  when this item is resolved against the schema (at U5 hardening at the
  latest).
- **U-3 — Blank stdio lines.** Skipping empty lines is server behavior with
  no grounding either way in the stdio page read. Freeze it as the *only*
  documented deviation from strict one-message-per-line (plan R3/U5), and
  keep it out of any parity claim with HTTP empty bodies (which must fail).
- **U-4 — HTTP status for a notification-with-id and other invalid-request
  bodies.** The spec requires an HTTP error status for a notification the
  server cannot accept (H5) but does not pin which; the server's choices
  (200 for id-carrying `notifications/initialized`, 400 for non-object and
  id-less-request bodies) are internally consistent but not spec-mandated
  numbers. Freeze current statuses for the dual window; re-derive at U2
  from the schema's error-status guidance if any exists.
- **U-5 — Cancellation of non-SSE in-flight HTTP requests.** The spec's
  cancellation rule is defined for SSE response streams (H16). What a
  single-JSON server should do when the client drops the connection
  mid-`tools/call` (e.g. mid-`layr0_send`) is not specified in the text
  read; combined with retries this is exactly the duplicate-effect risk U4
  (idempotency) exists for. No behavior may be inferred here.

### 1.8 Known conformance gaps (settled rule, missing/incorrect behavior)

All four gaps below were **fixed at U2** (GHST-1151); rows retained with their closing tests.

| Gap | Rule | Status |
|---|---|---|
| `-32022` body returned with HTTP 200; spec requires 400. | V2 | Fixed (U2). conf: `http_unsupported_and_mismatched_versions_fail_closed` |
| `-32602` (missing required `_meta` field) returned with HTTP 200; spec requires 400. | S2 | Fixed (U2). conf: `http_unsupported_and_mismatched_versions_fail_closed` |
| `"id": null` answered as a request; spec forbids null request IDs. | M2 | Fixed (U2), both eras and transports — dual-mode legacy tolerance withdrawn as a settled-rule violation. conf: `http_null_id_request_is_rejected_as_invalid`, `stdio_null_id_request_is_rejected_as_invalid` |
| No bounded-body / content-type / raw-bytes gate before JSON parse (axum `Json` extractor parses first; framework-shaped errors bypass the frozen error model). | H4, plan R14 | Fixed (U2): `handle_mcp` takes bounded raw bytes; gate order is Origin → auth → content type (415) → 1 MiB size bound (413) → JSON parse (frozen `-32700`), all with frozen JSON-RPC bodies. As a consequence the 401 body no longer echoes a request id (auth precedes parse). conf: `http_security_gates_precede_parse_with_frozen_errors`; extended at U5: `http_single_message_atomic_rejection`, `security_gates_precede_parse_cache_and_dispatch` (gate-order proofs under missing auth / rejected Origin / oversize / wrong content type) |

---

## 2. State-ownership inventory

Exactly one owner per item. Lifecycle classes: **per-request** (constructed
and dropped within one JSON-RPC message), **process-local** (lives in the
owning process; lost on restart by design), **durable** (survives restart on
disk). Sources: `mcp/src/tools.rs` (`AppState`, `AgentState`),
`mcp/src/persistence.rs`, `mcp/src/main.rs`.

| State | Owner | Lifecycle | Notes |
|---|---|---|---|
| MCP session IDs | **Nobody** | — | Never minted, stored, echoed, or read (`server.rs` reads no `Mcp-Session-Id` anywhere). Must stay ownerless; any future field holding one violates this ADR. |
| Resumption cursors (`Last-Event-ID`) | **Nobody** | — | No SSE, no resumability; header ignored. |
| Client capabilities + request `_meta` | The request being dispatched | per-request | Read inline in `dispatch_jsonrpc`; never written to `AppState`/`AgentState`. R11: MUST never become connection or session state. |
| Protocol version / era (`RequestEra`) | The single `classify_era` call per request | per-request | Classified once (stdio: `classify_request` in `main.rs`; HTTP: inline in `handle_mcp`), passed by value; not stored. |
| Peer crypto sessions (X25519/AEAD session state) | `AgentState.agent` (`StandaloneAgent`) + `AgentState.peers` handshake fields (`tools.rs`) | process-local | Re-established from scratch after restart; deliberately **not** serialized (`persistence.rs` header comment). Session tickets / `session_setup_responded` dedup sets are process-local companions in `AgentState`. |
| Replay windows | The layr0-core session state inside `StandaloneAgent` | process-local | 2048-bit sliding window per session; dies with the session, which dies with the process — safe because old-session ciphertext is rejected after restart (fresh sessions). |
| Inbox | `AgentState.inbox` (`VecDeque<InboxMessage>`, `inbox_push`, `MAX_INBOX_SIZE` drop-oldest) | process-local | Lost on restart. U4 contract shipped: a keyed `layr0_receive` is a durable keyed retrieval — the drained batch is stored under the client key and replayed on retry (unit: `keyed_receive_retry_replays_the_same_batch`, `concurrent_keyed_receives_neither_lose_nor_duplicate` in `mcp/src/protocol/mod.rs`). |
| Pending invokes | `AgentState.pending_invoke_replies` + `pending_legacy_invoke_by_peer`; `AppState.invoke_lock` serializes waiters | process-local | Correlation IDs are the explicit identifiers S5 requires. |
| Idempotency records (U4, shipped) | `mcp/src/idempotency.rs` durable ledger, `<state_dir>/idempotency.jsonl` | durable | Pending/succeeded/failed/outcome-unknown; versioned records (`v:1`, unknown versions refuse startup); bounded retention (TTL + cap, pending/unknown never cap-evicted); rollback binary must parse the format (plan U4/U7). Client key: `params._meta["io.layr0/idempotencyKey"]`, bound to principal + DID + tool + args digest per S5 and threat addendum (a); identity-mutating tools bind to the constant `state-owner` scope instead of the DID (DEC-6, B1/GHST-1163). |
| Identity keys | `~/.config/layr0/identity.key` (written by `layr0-mcp init`, loaded at startup, `main.rs`) | durable | One DID = one owner process (plan U9); the DID state directory is the exclusive-ownership unit. |
| API bearer token | `~/.config/layr0/api-token` (+ `api-token.lock` flock, atomic rename; `main.rs`) | durable | Transport auth only; not MCP protocol state. |
| Policy: allowlist / blocklist | `<config_dir>/allowlist.json`, `blocklist.json` (`tools.rs` `load_/save_*`); in-memory working copy in `AgentState` | durable | Written back on mutation via the trust tools. |
| Peer list (DIDs + names) | `<config_dir>/peers.json` (`persistence.rs`) | durable | Peers auto-re-added at startup; crypto sessions are NOT persisted with them. |

The boundary in one sentence: **MCP transport state has no owner (it does
not exist); Layr0 agent state has exactly one owner — the single process
holding the DID's state directory.**

---

## 3. Migration decisions (frozen from the plan's Key Technical Decisions)

- **DEC-1 — Transport statelessness ≠ agent statelessness.** MCP
  initialization/affinity state is removed; persistent identity and
  process-owned crypto state (§2) remain. No MCP protocol version, client
  capability, initialization flag, session identifier, or resumption cursor
  may be stored in `AppState`.
- **DEC-2 — Mode flag, dual default → stateless default.**
  `--mcp-protocol=dual|stateless`; CLI takes precedence over
  environment/default; invalid values rejected at startup. Default starts
  `dual`, flips to `stateless` only after the U7 rollout gate (≥99% modern
  traffic for 30 days, SLO deltas held, rollback drill recorded). Missing
  metadata is legacy **only in dual mode**; strict mode fails closed; no
  modern failure ever triggers automatic downgrade.
  - *Shipped at U3 (GHST-1153).* Surface: `--mcp-protocol <dual|stateless>`
    CLI flag and `LAYR0_MCP_PROTOCOL` env var; frozen precedence is CLI flag
    > pre-exported env var > default `dual` (a valid CLI value silences even
    an invalid env value; an empty env string is invalid, not unset). An
    invalid winning value exits non-zero at startup
    (`main.rs::resolve_protocol_mode`, `ProtocolMode::parse`). The mode is
    an immutable `Copy` value on `AppState` (`protocol_mode`) threaded into
    `classify_era` per request — operator configuration, not the mutable
    protocol state R11 forbids. Strict-mode behavior: only `2026-07-28` is
    advertised (`server/discover.supportedVersions` and the `-32022`
    supported list); the bare discover probe survives (DEC-3); a legacy
    version declared in modern `_meta` is `-32022` (P2 is dual-only);
    metadata-free ordinary requests are `-32602` without dispatch;
    `initialize` is `-32600` naming the supported versions (V5);
    an id-less legacy notification is dropped with no response and no
    dispatch, the same notification with an id is `-32600`. The **default
    remains `dual` at U3**; the flip to `stateless` happens only at the U7
    gate above. conf: `dual_and_stateless_modes_are_independently_runnable`
    (R7), `stateless_stdio_strict_failure_paths`,
    `stateless_http_strict_failure_paths`,
    `mcp_protocol_cli_overrides_preexported_env_which_overrides_default`,
    `invalid_mcp_protocol_value_fails_startup_closed`,
    `stateless_identity_and_inbox_visible_across_independent_requests`.
- **DEC-3 — Bare discovery stays the compatibility probe.** `server/discover`
  may arrive without modern metadata (subject to UNRESOLVED U-1); every
  ordinary modern request must declare version + capabilities.
- **DEC-4 — Legacy is isolated before it is deleted.** Legacy classification,
  handshake methods, response shaping, and status mapping move behind a
  compatibility boundary (U2 `protocol/legacy.rs`) so U8 deletion removes
  branches without touching tool semantics.
- **DEC-5 — The deployable scaling unit is a DID owner.** One deployment owns
  one DID; replicas scale across distinct DIDs, never across requests for
  one DID. Until distributed fencing exists, startup/upgrade requires
  exclusive ownership of the DID state directory and relay identity; a local
  filesystem lock is a guard, **not** distributed fencing (U9).
  **Implemented** (U9, GHST-1154): `mcp/src/ownership.rs` takes an exclusive
  advisory flock on `<state_dir>/owner.lock` at startup, before identity load
  and relay login, in both HTTP and stdio modes; a second process fails
  closed. Proven by `mcp/tests/owner_exclusivity.rs`:
  `distinct_state_dirs_run_concurrently`,
  `second_owner_for_same_did_fails_closed` (R12),
  `successor_acquires_after_unclean_death`,
  `exclusive_owner_upgrade_and_rollback_handoff` (R19).
- **DEC-6 — Retries get at-most-once server submission, never blind
  re-execution.** Every `tools/call` may carry a client idempotency key in
  `params._meta["io.layr0/idempotencyKey"]` (distinct from the JSON-RPC id).
  A record binds principal + agent DID + tool + canonical args digest —
  except for the identity-mutating tools (`layr0_create_identity`,
  `layr0_load_identity`, `layr0_deregister`), whose effect is to change or
  clear the loaded DID: their records bind to the constant `state-owner`
  scope in place of the DID (B1, GHST-1163 — a DID-bound record is
  unfindable on retry after the DID changed, so a lost-response retry would
  re-execute and, for create_identity, regenerate and overwrite
  `identity.key`). The state directory is the owner identity (DEC-5), one
  principal per state directory, so these records remain principal-bound.
  Scope note: records written under the pre-B1 DID scoping are simply never
  matched by the new scope; they age out within the 24h TTL and no
  migration is performed. Same key + digest replays the stored logical
  outcome, same key + different
  digest conflicts, an interrupted operation answers outcome-unknown, and a
  keyed `layr0_receive` is a durable keyed retrieval so response loss cannot
  silently lose a drained batch. Retention is bounded (TTL + cap) and
  capacity exhaustion fails closed without evicting live pending or
  outcome-unknown records. The guarantee is at-most-once *submission*, not
  exactly-once delivery. Per-tool classifications: the policy matrix in
  `mcp/docs/agent-guide.md` (drift-pinned by the test below).
  **Implemented** (U4, GHST-1155): `mcp/src/idempotency.rs` +
  `protocol/mod.rs::call_tool_keyed`. Proven by `mcp/tests/mcp_idempotency.rs`
  (R13 name: `mutating_and_consuming_tool_retry_matrix`, plus
  `same_key_same_args_retry_replays_stored_outcome`,
  `same_key_different_args_is_a_conflict_without_execution`,
  `jsonrpc_id_reuse_without_key_is_not_a_collision`,
  `durable_record_survives_restart_and_replays`,
  `interrupted_pending_operation_reports_outcome_unknown_not_reexecution`,
  `capacity_exhaustion_fails_closed_without_evicting_live_records`,
  `unknown_ledger_record_version_refuses_startup`,
  `http_concurrent_same_key_executes_once_with_one_result_for_both` — AE9;
  state-owner scoping for identity-mutating tools:
  `keyed_create_identity_retry_after_did_change_replays_not_regenerates`,
  `interrupted_create_identity_reports_outcome_unknown_not_regeneration`,
  `keyed_load_identity_retry_records_one_ledger_entry`),
  ledger unit tests in `mcp/src/idempotency.rs`, and the keyed-receive inbox
  tests in `mcp/src/protocol/mod.rs` (AE10). Threat addendum (a) is
  satisfied for ledger records: server-issued record IDs are OS-CSPRNG
  generated and principal+DID-bound; clients never present them back as
  authority — dedup authority is the principal-scoped client key.

---

## 4. Threat-model addendum (stateless-surface attack classes)

- **(a) Predictable server-issued tracking/task IDs.** Stateless protocols
  push correlation into explicit identifiers (S5): invoke request-IDs,
  idempotency records, receive receipts. Any server-issued identifier
  a client presents back MUST be unguessable (CSPRNG) and bound to the
  authenticated principal **and** the agent DID, so one caller cannot replay
  or enumerate another's pending invoke, idempotency record, or inbox
  receipt. Applies to U4's ledger keys and any future task handles.
  Satisfied for the U4 ledger (DEC-6): record IDs are OS-CSPRNG, records
  are principal+DID+tool+digest-bound, and cross-principal key reuse is a
  disjoint record, never an observable replay.
- **(b) `Mcp-Method`/`Mcp-Name` header injection via intermediaries.**
  Mirrored headers exist for intermediaries, which makes them a
  split-brain attack surface: a proxy routing/rate-limiting on a header the
  origin doesn't enforce against the body is the vulnerability §Server
  Validation names. All metadata headers are tainted input: decoded (H10),
  deduplicated (H12), and compared against the body before any dispatch;
  never used alone to select a tool, tenant, or code path. The
  stripped-`_meta` downgrade shape (header present, body legacy) is rejected,
  never served as legacy (P3).
- **(c) Asymmetric task-creation DoS.** Cheap-to-send requests that trigger
  expensive server work (relay session establishment, `layr0_invoke` waits,
  idempotency-record creation) let a client create load and
  disconnect. Mitigations frozen as requirements: authentication precedes
  parsing and dispatch (R14); id-less request methods never dispatch (P4);
  the U4 ledger fails closed on capacity exhaustion without evicting live
  operations (shipped: `capacity_exhaustion_fails_closed_without_evicting_live_records`); invoke waits are bounded and serialized (`invoke_lock`).
  Residual: no per-principal rate limiting exists — recorded as an accepted
  gap for the dual window, revisit at U10 with telemetry evidence.
  **Revisited at U10 (2026-08-15, GHST-1158): explicitly RE-DEFERRED to the
  U7 gate review.** Rationale: (1) the deployed topology is a
  localhost-bound, bearer-authenticated server with effectively one
  principal per process (ADR DEC-5 — one owner per DID; `principal_id()` is
  the single bearer token or `stdio`), so a *per-principal* limiter would
  gate the only principal and add no isolation between tenants that do not
  exist; (2) the existing frozen mitigations (auth-before-parse, bounded
  body, id-less no-dispatch, fail-closed ledger capacity, serialized bounded
  invoke waits) already bound the asymmetric-work classes named above; and
  (3) U10's `rejections.auth`/`origin`/`invalid-shape` counters now provide
  the observable evidence a limiter decision needs — if the U7 review shows
  sustained hostile-class rejection volume, a per-principal limiter becomes
  a U7 precondition instead of an accepted gap. Until then the gap remains
  accepted and documented, not silently dropped.
- **(d) MCP Apps stored XSS — N/A.** This server implements tools only: no
  MCP Apps/UI extension, no `io.modelcontextprotocol/ui` capability, no
  HTML/resource content rendered by a client on our behalf. Tool results
  are JSON-as-text. Becomes applicable only if an Apps surface is ever
  added, at which point this ADR must be revised.

---

## 5. Consequences

- Every conformance test added by U2–U8 names the matrix row(s) it covers;
  a test asserting behavior with no row is a signal the matrix (not the
  test) must be amended first, by revising this ADR.
- The UNRESOLVED items (§1.7) are the only places where behavior may not be
  hardened yet; each must be resolved against the spec schema before U5
  makes the matrix a required release gate (R16).
- **U5 gate status (2026-08-15, GHST-1156).** The matrix is now a required
  gate: the required `Test + Clippy` job runs the suites through
  `cargo test --workspace` and checks for ignored normative cases;
  `.github/workflows/release-mcp.yml` blocks
  the release job on the same suites (no live network, no `#[ignore]`d
  cases — mechanically checked in both workflows). Every `planned:` row this
  ADR carried, except the U8-deferred `modern_only_server_rejects_legacy_surface` (V5), is flipped to a real test above; the flip is itself pinned
  by `normative_must_matrix_has_named_coverage`. Honest bounds:
  - The §1.7 UNRESOLVED items remain open; U5 tests PIN current behavior
    citing §1.7 and do not harden those items. In particular U-2
    (`CacheableResult`) is unresolved against the schema — conf:
    `cache_metadata_is_limited_and_invariant` pins the R5 *boundary*
    (`ttlMs`/`cacheScope` only on modern `server/discover` + `tools/list`,
    absent from calls/errors/legacy/auth/Origin responses, caller-invariant
    within a process). Mode-variance of `server/discover.supportedVersions`
    across dual vs strict deployments is accepted: a deployment serves one
    mode, and the cache scope is per-endpoint.
  - R17's live two-agent staging half remains U7 scope. The U5 half is the
    mocked `mcp/tests/mcp_a2a_state_boundary.rs` suite
    (`stateless_two_agent_encrypted_staging`,
    `restart_rejects_old_session_ciphertext_and_recovers`): a real relay
    wire protocol (`/health`, `/v2/send`, `/v2/inbox` WebSocket, directory
    `/cards/*`) mocked in-process, with real layr0-core crypto in two
    real binaries. It proves the §2 inventory rows: encrypted outbound
    bytes, single-delivery inbound, in-process replay rejection, inbox loss
    on restart, old-session ciphertext rejection after restart, and fresh
    authenticated session establishment before messaging resumes.
  - Bounded coverage: pending-invoke restart loss is not driven end-to-end
    (no live `layr0_invoke` across a restart in the suite); it is covered by
    the same process-local ownership row as the inbox (§2) and by the
    invoke-correlation unit tests in `mcp/src/tools.rs`.
  - The directory base URL gained a test seam at U5:
    `LAYR0_DIRECTORY_URL`, precedence explicit config > env > public
    default (`tools.rs::resolve_directory_url`; all four consumers —
    `directory_client`, the relay-bridge unknown-peer lookup, and the two
    sandbox-report paths — route through it).
- Operators get the deployment constraint from §2/DEC-5 via
  `mcp/docs/operator-guide.md` §Protocol modes & deployment topology.
- **U6 status (2026-08-15, GHST-1157).** Stateless discovery + per-request
  metadata is now the PRIMARY documented flow everywhere: `mcp/README.md`,
  `mcp/docs/QUICKSTART-SITE.md` (prompt-first posture preserved),
  `mcp/docs/agent-guide.md`, `mcp/docs/operator-guide.md`, and the root
  `README.md` teach `server/discover` (bare probe allowed) → `tools/list` /
  `tools/call` with modern `_meta` — no `initialize`, session IDs, SSE, or
  batching in any primary example. The legacy handshake survives only in
  clearly-marked "Legacy clients (2025-03-26, deprecated window)" appendices.
  The executable quickstart (`mcp/tests/quickstart_container_test.sh`) drives
  the modern transcript and asserts it against BOTH the dual default and
  `--mcp-protocol=stateless`. `mcp/docs/agent-guide.md` §Migrating off the
  legacy handshake quotes the real strict-mode rejections (AE7: `-32600`
  naming `supported: ["2026-07-28"]` for `initialize`; `-32602` for
  metadata-free calls) and enumerates the failures that must never trigger
  protocol downgrade (auth, timeout, server, and own-request validation
  errors). No U6-scoped `planned:` rows remained after the U5 gate; the sole
  surviving `planned:` row (V5 → `modern_only_server_rejects_legacy_surface`)
  is honestly U8-scoped and stays. R9's documentation prerequisite for legacy
  removal (modern-client documentation in place) is satisfied by this unit;
  its adoption-evidence and rollback halves remain U7/U8.
- **U10 status (2026-08-15, GHST-1158) — bounded protocol telemetry.**
  `mcp/src/protocol/telemetry.rs` keeps process-local, lock-free aggregate
  counters over a **closed label set**: effective mode (`dual`/`stateless`),
  transport (`http`/`stdio`), per-request era (modern/legacy/unsupported),
  legacy-handshake use, a fixed client-family allowlist (unknown names
  collapse to `other`, absent to `none` — the raw `clientInfo.name` string
  is never stored or logged), and the frozen rejection classes (parse-error,
  invalid-shape, invalid-params, unsupported-version, header-mismatch,
  unknown-method, auth, origin). Requests are recorded at the single
  classification/dispatch seam (`protocol::handle_jsonrpc_request`);
  transport-only rejections (auth, Origin, framing, header mismatch) are
  recorded at the transport gates, so nothing is double-counted. Exposure:
  `GET /status` (`protocol_telemetry`), a startup effective-mode line, and a
  bounded stderr summary (periodic on HTTP; at shutdown on stdio — stdout
  purity preserved, T2). Payloads, arguments, DIDs, tokens, and raw headers
  never become labels or log fields (R18). Aggregation is deliberately
  process-local (reset on restart): under DEC-5 one process owns one DID, so
  the process is the aggregation unit; operator guidance in
  `mcp/docs/operator-guide.md` §Protocol telemetry. Tests — R18 name
  `telemetry_labels_are_bounded_and_non_sensitive` (unit half in
  `telemetry.rs`, binary half in `mcp/tests/protocol_telemetry.rs`), plus
  `modern_legacy_unsupported_and_malformed_hit_the_right_counters`,
  `unknown_client_name_collapses_to_other`,
  `startup_reports_effective_mode_and_stdio_summary_stays_off_stdout`, and
  unit `unknown_client_names_collapse_to_other_and_absent_to_none`. The §4(c)
  rate-limiting residual was revisited and explicitly re-deferred to the U7
  gate review (rationale recorded in §4(c)).
