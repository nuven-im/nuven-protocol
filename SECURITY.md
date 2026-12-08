# Security policy

## Reporting a vulnerability

Email **iletisim@nuven.tr** with the subject "Security". Please include steps to reproduce and
the affected component (protocol, web app, iOS app, Windows app, server, node software).

- We reply within 3 working days and keep you informed until it is fixed.
- Please give us 90 days before publishing, or less once a fix has shipped.
- We won't take legal action against good-faith research that follows this policy: don't access
  other people's data, don't degrade the service, and stop and tell us once you've shown the issue.

## Scope

- This repository: protocol design, specification, reference code, test vectors.
- The Nuven apps (iOS, web at engine.nuven.im, Windows) and the API at api.nuven.im.
- nuven-node and the push relay.

Out of scope: denial-of-service by volume, social engineering, reports from automated scanners
without a demonstrated impact, missing best-practice headers without an exploit.

## Status

The protocol has **not yet been independently audited**. The ProVerif models in `proverif/` were
written by the Nuven team. Findings in the cryptographic design are especially welcome.

Researchers who report valid issues are credited here (with permission).
