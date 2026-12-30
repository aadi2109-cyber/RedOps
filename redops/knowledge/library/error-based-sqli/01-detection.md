---
title: Error-based SQL injection, detection
priority: 10
---
# Error-based SQL injection: detection

Use these notes only against targets that are in scope. Prefer the tools that are listed; do not invent options.

## What to look for
- A parameter whose value reaches a database query: search boxes, ids, sort and filter fields, login fields, cookies and headers that the application reads.
- A database error in the response after a single quote or other syntax-breaking character is sent: error text from MySQL/MariaDB ("You have an error in your SQL syntax"), PostgreSQL ("syntax error at or near", "unterminated quoted string"), SQL Server ("Unclosed quotation mark", "Incorrect syntax near"), Oracle ("ORA-01756", "ORA-00933"), SQLite ("unrecognized token", "near ... syntax error").
- A changed response length, status code (often 500) or page structure between a normal value, a value with a stray quote, and a value with two quotes. The stray quote breaking the page while two quotes do not is a strong sign.

## Order of checks
1. Record the normal response for the parameter (status, length, title).
2. Send a single quote, then two quotes. Compare against the normal response.
3. If both behave like the normal value, try a numeric parameter with a simple arithmetic change (for example 5 and 6-1 should give the same page) before assuming it is not injectable.
4. Only after a difference is seen, hand the request to the scanner that is available (the injection tool in the tool list) with the exact parameter named.

## Reading results
- A reflected database error is evidence of injection but not proof of exploitability: say what was seen and where.
- A generic error page with no database text is weaker evidence: mark it as a lead, not a finding.
- If an error page names a file path, a table, or a database user, treat it as information disclosure and report it separately.
