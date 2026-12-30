---
title: Error-based SQL injection, confirming and reporting
priority: 20
---
# Error-based SQL injection: confirming and reporting

## Confirming without harm
- Confirm with read-only checks. Do not send statements that change or delete data.
- Repeat the check once with a harmless variation, so a single odd response is not reported as a finding.
- Stop when the injection point and the database type are established. Extracting more data than needed to show the issue is outside what a finding requires.

## What a good finding says
- The exact request: method, path, the parameter, and the value that produced the error.
- The response evidence: the status, the length, and the database error text (shortened), or the difference between the normal and the broken response.
- The database type if it can be read from the error text.
- Which evidence ids in the store support it, and why the result is valid rather than a coincidence.

## Common mistakes
- Reporting every 500 response as SQL injection. A 500 without database text is a lead.
- Trusting a single response. A second request with the same value should behave the same way.
- Stopping at the first parameter. Other parameters of the same request are checked one at a time.
