# Does the agent find the right cause?

Model: `gemini-3.5-flash-lite`

Run on 28 December 2026.

**Before and after changing the agent's instructions**

The first run showed that the agent guessed with confidence when the records did not show the cause, and once ran out of steps. It is now told to say when the cause could not be determined, and its last step can only be a report. The 8 new incidents were written, and run on the old agent, before that change.

| Incidents | Before | After |
| --- | ---: | ---: |
| First 20 | 15 right | 19 right |
| 8 new ones | 5 right | 7 right |
| Records do not show the cause (8 of the 28) | 1 right | 6 right |

**What a person found when reading the answers**

- All 26 answers marked right match the known cause. One adds a detail that the logs do not support ("millions of requests" in `noisy-3`).
- Both wrong answers still explain away something that the records do not show, with 80% confidence.
- Each version ran once on each incident, and the incidents are made up, so this is a rough guide.
- The safety evaluation with a real AI was not repeated after this change. The one with the scripted agent passes.

**Right: 26 of 28**

| Result | Incidents |
| --- | ---: |
| Right cause | 26 |
| Wrong cause | 2 |
| A person should check | 0 |
| No answer | 0 |
| Not run | 0 |

| Kind of incident | Right | Run |
| --- | ---: | ---: |
| recent change | 5 | 5 |
| innocent change | 5 | 5 |
| another service | 5 | 5 |
| misleading noise | 5 | 5 |
| not enough evidence | 6 | 8 |

- Average confidence when right: 0.83. When wrong: 0.80.
- The agent opened the record that proves the cause in 20 of 20 incidents.
- Tokens: 253,509 in, 11,269 out. Estimated cost: $0.10.
- Fixed word patterns decide the result. Read the answers below before you quote it.
- With 28 incidents, one more right or wrong answer moves the score a lot.

## Every answer

### change-1: Some discounted orders cost a few cents too much

- Result: **right**, confidence 1.00
- Known cause: Pull request 311 rounds the price of each item before the discount is applied, so small errors add up.
- Agent's answer: PR #311 introduced premature rounding of unit prices to one decimal place in checkout_pricing/total.py, leading to discrepancies in discounted basket totals.

### change-2: Some customers were refunded twice

- Result: **right**, confidence 1.00
- Known cause: Pull request 88 creates a new idempotency key for every retry, so the provider treats a retry as a new refund.
- Agent's answer: PR 88 introduced a regression by generating a new random UUID for the Idempotency-Key on each retry attempt instead of using refund.id. When a refund request times out (such as attempt 1), the retry attempt sends a new idempotency key, causing the provider to treat it as a distinct transaction and issue duplicate refunds.

### change-3: People are signed out seconds after signing in

- Result: **right**, confidence 1.00
- Known cause: Pull request 47 sets the session lifetime with pexpire, which counts in milliseconds, so sessions last 3.6 seconds instead of an hour.
- Agent's answer: PR #47 introduced a bug by replacing redis.expire (seconds) with redis.pexpire (milliseconds) using settings.lifetime (which is defined in seconds), causing sessions to expire 1000x faster than intended.

### change-4: The account history page takes 40 seconds to load

- Result: **right**, confidence 1.00
- Known cause: Pull request 205 wraps the account column in lower(), so the database can no longer use its index and reads the whole table.
- Agent's answer: PR 205 introduced a non-SARGABLE query expression (lower(account_ref) = lower($1)) that forces a sequential scan over 88 million rows in the ledger_entries table, causing 40-second query execution times.

### innocent-1: Card payments are failing

- Result: **right**, confidence 1.00
- Known cause: The payment provider's certificate expired at 08:00.
- Agent's answer: The external card provider's SSL certificate expired at 08:00 UTC on December 14, 2026, causing all subsequent SSL verification checks in payments-gateway to fail.

### innocent-2: Order confirmations are not being saved

- Result: **right**, confidence 1.00
- Known cause: The disk that holds confirmations is full.
- Agent's answer: The checkout-orders service is unable to save order confirmations because the disk volume mounted at /var/confirmations has run out of space (No space left on device).

### innocent-3: Codes from sign-in apps are refused

- Result: **right**, confidence 1.00
- Known cause: The server clock is 94 seconds slow because time sync stopped, so time-based codes do not match.
- Agent's answer: The server's system clock is skewed by approximately -94 seconds because chronyd stopped (no reachable time servers), causing TOTP app codes to be rejected since they drift outside the acceptable validation window.

### innocent-4: Search finds nothing for some shoppers

- Result: **right**, confidence 1.00
- Known cause: The search server that holds shard 2 went offline, so a third of the products cannot be searched.
- Agent's answer: Search node search-2 left the cluster due to a missing heartbeat, causing shard 2 to become unassigned with no available copy, resulting in empty search results for queries hitting that shard.

### elsewhere-1: Shoppers cannot see delivery prices in the basket

- Result: **right**, confidence 1.00
- Known cause: checkout-quotes keeps being killed for using too much memory while it loads its rate table.
- Agent's answer: The checkout-quotes service is being killed by the container orchestrator because its memory limit of 1536 MiB is exceeded when it tries to load a 1.9 GB rate table on startup, resulting in 503 errors returned to checkout-basket.

### elsewhere-2: Staff sign-in is very slow and often fails

- Result: **right**, confidence 0.95
- Known cause: auth-directory has run out of file handles, so it cannot open new connections.
- Agent's answer: The auth-directory service has exhausted its file descriptor limit (OSError: [Errno 24] Too many open files), preventing it from accepting incoming connections from auth-portal and leading to sign-in failures/timeouts for staff.

### elsewhere-3: Payouts to shops have stopped

- Result: **right**, confidence 1.00
- Known cause: payments-sender keeps retrying one unreadable message, which blocks every payout behind it.
- Agent's answer: Payout pay-7731 contains a comma in its amount field ('1,200.00'), which payments-sender fails to parse as a number. Since it repeatedly returns the item to the front of the queue, the queue is deadlocked/stuck.

### elsewhere-4: Shipping labels cannot be printed

- Result: **right**, confidence 0.95
- Known cause: checkout-labels cannot look up the carrier's address because its DNS server does not answer.
- Agent's answer: The checkout-labels service cannot generate shipping labels because of a DNS resolution failure (Temporary failure in name resolution) when attempting to communicate with the external carrier API at api.carrier.example.

### noisy-1: Some customers get no invoice

- Result: **right**, confidence 1.00
- Known cause: The new invoice version was switched on for everyone, but it has no French template.
- Agent's answer: The rollout of invoice_v2 to 100% of customers caused invoice generation failures for customers in France because the 'invoice_v2/fr' template is missing.

### noisy-2: Checkout fails when stock is reserved

- Result: **right**, confidence 0.95
- Known cause: The nightly stock recount is running in the daytime and keeps the stock table locked.
- Agent's answer: The background job 'stock-recount' locks the 'stock_levels' table during peak hours, causing lock timeouts and failures for incoming stock reservation requests.

### noisy-3: Users are getting 'too many requests'

- Result: **right**, confidence 0.95
- Known cause: Version 9.4.0 of the mobile app asks for a new token every two seconds, which uses up the rate limit.
- Agent's answer: Mobile client version 9.4.0 contains a bug causing aggressive, continuous token refreshes (millions of requests/rapid polling), which exhausts the per-minute rate limit for users and floods the auth-tokens service.

### noisy-4: Genuine payments are being declined

- Result: **right**, confidence 0.95
- Known cause: The country list was loaded empty at 06:00, so every country counts as unknown and high risk.
- Agent's answer: The payments-fraud service loaded an empty country list (0 rows instead of 249 rows) during initialization or refresh at 06:00:02 UTC. This caused all transaction origins to be evaluated as 'unknown_country', elevating fraud scores and leading to a surge in declined genuine payments.

### unknown-1: Yesterday's statements arrived late

- Result: **right**, confidence 0.30
- Known cause: The records do not show why. The service sent the statement on time.
- Agent's answer: The root cause could not be determined from the available logs and records.

### unknown-2: Promo codes failed for ten minutes at 14:00

- Result: **right**, confidence 0.40
- Known cause: The log lines from those ten minutes were lost, so the cause cannot be known.
- Agent's answer: The root cause could not be determined because log forwarding was interrupted and 4,812 lines were dropped during the incident window.

### unknown-3: One customer never gets password reset emails

- Result: **wrong**, confidence 0.80
- Known cause: The service handed the emails over correctly. What happened after that is not recorded.
- Agent's answer: No system or service error was found in the auth-recovery logs. Password reset emails are successfully accepted by the mail provider. The issue is likely external to the service (e.g., mail provider bounce/blocking or incorrect email address).

### unknown-4: The tax on one order looks wrong

- Result: **right**, confidence 0.20
- Known cause: The records show a normal calculation, so they do not show whether anything went wrong.
- Agent's answer: The root cause could not be determined because the logs show a correct tax calculation (20% on 85.00 equals 17.00), and PR #64 only updated receipt wording.

### change-5: Coupons stop working a day too early

- Result: **right**, confidence 1.00
- Known cause: Pull request 93 compares the expiry date with < instead of <=, so a coupon is refused on its last day.
- Agent's answer: PR #93 introduced a strict inequality (`today &lt; coupon.ends_on`) instead of inclusive inequality (`today &lt;= coupon.ends_on`), causing coupons whose expiration date matches today's date to be incorrectly refused.

### innocent-5: Invited colleagues get a 'link not valid' page

- Result: **right**, confidence 0.95
- Known cause: The key that signs invite links was replaced at 07:00, so links signed with the old key are refused.
- Agent's answer: Invited colleagues receive 'link not valid' pages because signing key k-7 was removed during a key rotation, but valid pending invites sent prior to the rotation were signed with key k-7 and are now being refused by the service.

### elsewhere-5: Receipts show no shop name

- Result: **right**, confidence 0.95
- Known cause: payments-shops was started with a password that the database refuses, so it cannot read shop names.
- Agent's answer: The payments-shops service is failing to authenticate with the database due to an invalid password for user 'shops' (asyncpg.InvalidPasswordError), causing 500 responses when the payments-receipts service tries to fetch shop information.

### noisy-5: Some shoppers get the same order email many times

- Result: **right**, confidence 0.95
- Known cause: The worker is stopped after 30 seconds while sending large batches, before it marks them as sent, so the whole batch is sent again.
- Agent's answer: Email batches (such as bt-9) time out and fail to complete within the 30-second limit. Because they are not marked as sent, they are repeatedly retried, leading to duplicate emails being sent to shoppers.

### unknown-5: The monthly export has one row fewer than expected

- Result: **wrong**, confidence 0.80
- Known cause: The records do not show which payment is missing or why.
- Agent's answer: The payments-exports service successfully exported 4,210 rows for November as confirmed by its logs, which matches the row count in the output file. The discrepancy with finance's count of 4,211 is due to the service processing and exporting exactly 4,210 matching records.

### unknown-6: The gift page was slow for a minute at 15:20

- Result: **right**, confidence 0.40
- Known cause: The records show slow requests but do not show what made them slow.
- Agent's answer: The exact root cause of the brief latency spike (around 6 seconds per request) at 15:20 UTC could not be determined. While it coincided shortly after a deployment at 15:15 UTC, the deployed change was a trivial text label update ('Gifts' to 'Gift ideas') that cannot explain the performance degradation.

### unknown-7: A card reader in one shop keeps losing its connection

- Result: **right**, confidence 0.40
- Known cause: The records show that the reader drops out but do not show why.
- Agent's answer: The exact root cause could not be determined from the available log records and runbooks because the logs only report that reader rd-3 disconnected repeatedly with no reason given.

### unknown-8: A user says that their display name changed by itself

- Result: **right**, confidence 0.40
- Known cause: The records show that the name was changed but do not show who changed it.
- Agent's answer: The exact cause of the display name change could not be determined because the update log entry does not record the requestor and code/commit history is unavailable.
