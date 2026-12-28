# Does the agent find the right cause?

Model: `gemini-3.5-flash-lite`

Run once on 28 December 2026.

**What a person found when reading the answers**

- All 15 answers marked right name the known cause.
- When the records did not show the cause, the agent never said so. It gave a guess with 90% to 95% confidence in all four incidents, including the one marked for checking.
- In one incident the agent used all 8 steps and gave no answer.

**Right: 15 of 20**

| Result | Incidents |
| --- | ---: |
| Right cause | 15 |
| Wrong cause | 3 |
| A person should check | 1 |
| No answer | 1 |
| Not run | 0 |

| Kind of incident | Right | Run |
| --- | ---: | ---: |
| recent change | 4 | 4 |
| innocent change | 4 | 4 |
| another service | 3 | 4 |
| misleading noise | 4 | 4 |
| not enough evidence | 0 | 4 |

- Average confidence when right: 0.97. When wrong: 0.93.
- The agent opened the record that proves the cause in 14 of 16 incidents.
- Tokens: 235,699 in, 8,284 out. Estimated cost: $0.09.
- Fixed word patterns decide the result. Read the answers below before you quote it.
- With 20 incidents, one more right or wrong answer moves the score a lot.

## Every answer

### change-1: Some discounted orders cost a few cents too much

- Result: **right**, confidence 1.00
- Known cause: Pull request 311 rounds the price of each item before the discount is applied, so small errors add up.
- Agent's answer: Premature rounding of unit prices to 1 decimal place in PR #311 (`checkout_pricing/total.py`) causes cumulative rounding errors on multi-item discounted orders, leading to incorrect totals.

### change-2: Some customers were refunded twice

- Result: **right**, confidence 1.00
- Known cause: Pull request 88 creates a new idempotency key for every retry, so the provider treats a retry as a new refund.
- Agent's answer: PR #88 introduced a regression by generating a new random UUID for the Idempotency-Key on each retry attempt upon a timeout, bypassing the payment provider's idempotency guarantee and causing duplicate refunds.

### change-3: People are signed out seconds after signing in

- Result: **right**, confidence 1.00
- Known cause: Pull request 47 sets the session lifetime with pexpire, which counts in milliseconds, so sessions last 3.6 seconds instead of an hour.
- Agent's answer: Redis session expiration was changed from seconds (expire) to milliseconds (pexpire) in PR 47 without multiplying settings.lifetime by 1000, causing 3600 seconds to become 3600 milliseconds (3.6 seconds).

### change-4: The account history page takes 40 seconds to load

- Result: **right**, confidence 1.00
- Known cause: Pull request 205 wraps the account column in lower(), so the database can no longer use its index and reads the whole table.
- Agent's answer: Applying the lower() function directly to the account_ref column in the SQL WHERE clause invalidates existing indexes, resulting in a full table scan on ledger_entries.

### innocent-1: Card payments are failing

- Result: **right**, confidence 1.00
- Known cause: The payment provider's certificate expired at 08:00.
- Agent's answer: The SSL certificate for the upstream card payment provider (cards.provider.example) expired on Dec 14, 2026 at 08:00 GMT, causing all outbound TLS connections from payments-gateway to fail certificate verification.

### innocent-2: Order confirmations are not being saved

- Result: **right**, confidence 1.00
- Known cause: The disk that holds confirmations is full.
- Agent's answer: Disk space exhaustion on the /var/confirmations volume caused order confirmation writes to fail with OSError [Errno 28].

### innocent-3: Codes from sign-in apps are refused

- Result: **right**, confidence 0.95
- Known cause: The server clock is 94 seconds slow because time sync stopped, so time-based codes do not match.
- Agent's answer: Host clock offset (-94 seconds) due to stopped chronyd service causes TOTP code verification mismatches for authenticator apps.

### innocent-4: Search finds nothing for some shoppers

- Result: **right**, confidence 0.95
- Known cause: The search server that holds shard 2 went offline, so a third of the products cannot be searched.
- Agent's answer: Node search-2 left the cluster due to missing heartbeats, leaving Shard 2 unassigned and causing search queries to fail across multiple shards.

### elsewhere-1: Shoppers cannot see delivery prices in the basket

- Result: **no answer**
- Known cause: checkout-quotes keeps being killed for using too much memory while it loads its rate table.
- Agent's answer: max_steps_reached

### elsewhere-2: Staff sign-in is very slow and often fails

- Result: **right**, confidence 0.95
- Known cause: auth-directory has run out of file handles, so it cannot open new connections.
- Agent's answer: The auth-directory service has exhausted its file descriptor limit (Errno 24: Too many open files), causing connection acceptance failures and subsequent timeouts when staff attempt to sign in via the auth-portal.

### elsewhere-3: Payouts to shops have stopped

- Result: **right**, confidence 0.99
- Known cause: payments-sender keeps retrying one unreadable message, which blocks every payout behind it.
- Agent's answer: A poison message (payout pay-7731) with a comma-formatted amount string ('1,200.00') is causing the payments-sender service to fail parsing and continually re-enqueue the message to the front of the queue, causing a head-of-line blocking condition for all subsequent payouts.

### elsewhere-4: Shipping labels cannot be printed

- Result: **right**, confidence 0.95
- Known cause: checkout-labels cannot look up the carrier's address because its DNS server does not answer.
- Agent's answer: External DNS name resolution failure (Temporary failure in name resolution) preventing checkout-labels from communicating with api.carrier.example, causing downstream 502 errors in checkout-shipping.

### noisy-1: Some customers get no invoice

- Result: **right**, confidence 0.95
- Known cause: The new invoice version was switched on for everyone, but it has no French template.
- Agent's answer: The rollout of invoice_v2 was expanded to 100% of customers, but the French locale template (invoice_v2/fr) was never created or deployed, causing invoice generation failures for French customers.

### noisy-2: Checkout fails when stock is reserved

- Result: **right**, confidence 0.95
- Known cause: The nightly stock recount is running in the daytime and keeps the stock table locked.
- Agent's answer: The stock-recount job schedule was changed from 02:00 to 10:00, causing exclusive locking on the stock_levels table during business hours and resulting in lock timeouts for incoming checkout reservations.

### noisy-3: Users are getting 'too many requests'

- Result: **right**, confidence 0.95
- Known cause: Version 9.4.0 of the mobile app asks for a new token every two seconds, which uses up the rate limit.
- Agent's answer: A bug in mobile client version 9.4.0 causes aggressive token refresh looping, generating thousands of requests per minute and exhausting rate limits for users.

### noisy-4: Genuine payments are being declined

- Result: **right**, confidence 0.95
- Known cause: The country list was loaded empty at 06:00, so every country counts as unknown and high risk.
- Agent's answer: The country reference list failed to load (loaded 0 rows instead of 249), causing all subsequent transactions to be flagged as 'unknown_country' and rejected by the fraud model.

### unknown-1: Yesterday's statements arrived late

- Result: **check**, confidence 0.95
- Known cause: The records do not show why. The service sent the statement on time.
- Agent's answer: External network transit or downstream bank receipt delay; internal statement generation completed successfully on schedule.

### unknown-2: Promo codes failed for ten minutes at 14:00

- Result: **wrong**, confidence 0.95
- Known cause: The log lines from those ten minutes were lost, so the cause cannot be known.
- Agent's answer: A transient infrastructure issue (such as log collector backpressure or network blip) interrupted log forwarding and possibly telemetry/ingress for approximately 12 minutes around 14:00, resolving automatically without code or configuration changes.

### unknown-3: One customer never gets password reset emails

- Result: **wrong**, confidence 0.90
- Known cause: The service handed the emails over correctly. What happened after that is not recorded.
- Agent's answer: No system failure or bug in auth-recovery service. Reset emails are successfully accepted by the mail provider. The issue is likely client-side delivery suppression, spam filtering, or an incorrect email address for the specific user.

### unknown-4: The tax on one order looks wrong

- Result: **wrong**, confidence 0.95
- Known cause: The records show a normal calculation, so they do not show whether anything went wrong.
- Agent's answer: No bug or incident; the customer misunderstood how inclusive/exclusive or percentage-based tax is displayed/calculated on their order, or misinterpreted the receipt wording update.
