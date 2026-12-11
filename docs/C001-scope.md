# PCP v0.1 — scope and invariants

PCP specifies portable action authority. It defines identity kinds, signed grants, revocation, budget state, receipts, recovery boundaries, and explicit bindings to adjacent protocols.

## 1. Identity and authority

| kind | identifier | authority role |
| --- | --- | --- |
| principal | <code>urn:pcp:principal:…</code> | human source of issuance, revocation, and recovery authority |
| agent | <code>urn:pcp:agent:…</code> | software subject that acts only under a live grant |
| device | <code>urn:pcp:device:…</code> | key-holding subject that acts only under a live grant |

The kind field must match the URN. Reusing an ID across kinds returns <code>identity_collapse</code>.

A signed grant supplies authority. Authentication only proves control of an identity or transport credential. Carrier handles, OAuth identities, MCP sessions, chat identities, and TLS peers require an explicit binding before they can present a PCP subject.

A hosting workspace, chat host, or agent host is not an issuer. Carrying or hosting an agent confers no authority; only a principal-signed grant does. A host is a carrier, the same boundary as <code>carrier_is_not_authority</code>. Presenting the role <code>workspace</code>, <code>chat_host</code>, or <code>agent_host</code> as the issuer fails that code. A host is not a fourth identity kind.

## 2. Grant liveness

An action is allowed only when all checks succeed:

1. strict schema and duplicate-key validation;
2. active issuer key and valid Ed25519 signature over RFC 8785 JCS bytes;
3. known subject whose kind matches its URN;
4. current time inside <code>[not_before, expires_at)</code>;
5. no effective grant or family revocation in the authoritative revision;
6. exact purpose and audience;
7. requested actions and resources contained by the grant scope;
8. parent constraints satisfied for any child grant; and
9. atomic budget reservation completed for every requested unit.

The live interval in check 4 is half-open: <code>not_before</code> is inclusive and <code>expires_at</code> is exclusive. When <code>not_before</code> is null, the start is <code>issued_at</code>.

### Expiry

An expired grant is invalid. PCP has no implicit renewal. A receipt, a retry, a refresh, or a later observation does not move <code>expires_at</code>. Restoring authority requires a newly signed grant. Editing <code>expires_at</code> or any other grant byte without a new principal signature fails signature verification. The previous bytes remain the issued grant.

v0.1 defines no clock-skew allowance and no wrap-up grace period. Verifiers MUST NOT extend validity past <code>expires_at</code> and MUST NOT treat a grant as live before its start.

Signature verification alone establishes historical authenticity. It does not establish current liveness.

For a bundle queued while the recipient is offline, the receiving verifier MUST evaluate the grant using its current time when authorizing the requested operation. A bundle may arrive intact within the carrier's lifetime after the PCP grant has expired. If the other checks pass and the decision time is at or after `expires_at`, the verifier returns `expired` before context release or execution. The sender's enqueue time and any previous transport acknowledgement do not extend the grant. See the [offline delivery conformance case](conformance.md#offline-delivery-after-grant-expiry).

## 3. Purpose, audience, and scope

v0.1 purpose matching is exact string equality. Implementations do not infer purpose from natural language, agent names, transport channels, or nearby purpose codes.

Scope contains explicit action and resource sets. Wildcards are outside the v0.1 core profile. A registered resource group may stand for a set only when the verifier resolves the exact group revision before authorization and includes that revision in evidence.

Audience identifies the service or origin allowed to consume the grant. A request for another audience fails <code>grant_binding_mismatch</code>.

## 4. Budgets

Budgets are optional positive-integer limits. Units and atomic state transitions are defined in [budget-ledger.md](budget-ledger.md). A present budget is enforced before the action starts.

The ledger serializes revocation and reservation decisions per grant. Reserved and committed amounts count against the limit. Released amounts become available after a signed release event.

## 5. Delegation

Subdelegation requires <code>allow_subdelegation: true</code>. A child must satisfy:

- exact parent purpose and audience;
- child action and resource sets contained by the parent sets;
- a time window contained by the parent window;
- explicit issuer authority to create the child; and
- parent-budget reservation for every child limit.

A child violation returns <code>delegate_forbidden</code> or <code>scope_invalid</code>. Sibling children cannot reserve the same parent budget.

## 6. Revocation and stop

A signed <code>pcp_revocation</code> names a grant, family, or both and carries a monotonic authority revision. Every online authorization reads authoritative revocation state. An unavailable check returns retryable <code>verification_unavailable</code>.

A user stop creates or causes an effective revocation before further work is authorized. Existing durable effects and receipts remain in history. A reservation whose side effect has not started is released. A completed side effect remains charged and receives a receipt.

## 7. Consent and confirmation

The issuer signature records the principal’s grant decision. Product consent, UI confirmation, and organizational approval remain distinct evidence. A protocol binding can require that evidence and cite its receipt.

AAA human-confirmation requirements remain effective after PCP authorization. Context Layer approval and reduction decisions remain effective after PCP authorization.

## 8. Receipts

Every action that reaches a side effect produces a signed PCP receipt before success. Receipts bind request and result digests, grant, subject, action, budget events, external evidence, and the preceding receipt digest. See [receipt-integrity.md](receipt-integrity.md).

## 9. Recovery

Recovery restores the principal’s control of issuer keys. It never issues or extends a grant. Recovery rotates compromised keys and publishes an authoritative key revision. A deployment should revoke grant families created under a compromised key.

### Key rotation

A <code>pcp_recovery</code> or <code>pcp_key_rotation</code> object presented as a grant fails <code>recovery_is_not_a_grant</code>. Recovery never mints a grant.

Key rotation leaves already-issued grant bytes unchanged. The verifier MUST NOT re-sign a grant in place. Grants issued after rotation are new documents signed with the new key. An already-issued grant still verifies under the key id in its signature while that key remains in the issuer’s published set. Removing that key fails <code>unknown_issuer</code>, as in [receipt-integrity.md](receipt-integrity.md). A published key with an invalid signature fails <code>bad_signature</code>.

## 10. Adjacent ownership

- Context Layer owns private-context requests, disclosure policy, scoped bundles, writeback proposals, and its receipts. A memory-parser record (<code>memory_parser_record</code>) or session receipt (<code>session_receipt</code>) is context. Presented as authority, it fails <code>parser_record_forbidden</code>. A Context Layer pass (<code>context_pass</code>), disclosure (<code>context_disclosure</code>), scoped bundle (<code>scoped_bundle</code>), or PCP context-authorization binding (<code>pcp_context_authorization</code>) authorizes asking for or receiving context, not acting. Presented as the grant, it fails <code>cl_type_forbidden</code>.
- AAA owns discovery metadata and declared action surfaces.
- Legatus owns coordination envelopes, clock, floor, causality, and transitions.
- Product runtimes own planning, execution, and user experience.

PCP bindings cite adjacent objects by ID and canonical digest. They do not rename or embed those protocol types. See [integration-bindings.md](integration-bindings.md).

## 11. Published scope

This repository publishes schemas, reference behavior, and deterministic tests. It publishes no issuer, key service, durable ledger, Context Layer service, AAA site, Legatus runtime, or product executor.

## 12. Related work

These references are informative. PCP can use other carriers.

- **RFC 9622, An Abstract Application Programming Interface (API) for Transport Services.** Applications declare transport requirements so the implementation can choose a protocol and network path at runtime. Message lifetime is a transmission hint. A `Sent` event can mean the data reached a local buffer. PCP evaluates grant expiry at authorization time and uses a signed receipt to record a completed side effect. [RFC 9622 §2](https://www.rfc-editor.org/rfc/rfc9622.html#section-2), [§9.1.3.1](https://www.rfc-editor.org/rfc/rfc9622.html#section-9.1.3.1), [§9.2.2.1](https://www.rfc-editor.org/rfc/rfc9622.html#section-9.2.2.1).
- **RFC 9171, Bundle Protocol Version 7.** Store-carry-forward delivery allows nodes to exchange bundles across intermittent links. A BP bundle has its own lifetime. That lifetime governs how long the network can carry the bundle. The signed PCP grant separately bounds when the recipient may act. [RFC 9171 §1](https://www.rfc-editor.org/rfc/rfc9171.html#section-1), [§5.5](https://www.rfc-editor.org/rfc/rfc9171.html#section-5.5).
