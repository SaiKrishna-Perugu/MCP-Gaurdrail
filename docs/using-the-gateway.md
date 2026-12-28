# Using the gateway

This guide covers three jobs: letting people sign in, connecting an agent, and approving what the agent asks to do. For a two-minute look without any setup, run `uv run python scripts/hitl_demo.py`.

## How the pieces fit

1. An agent asks the gateway to use a tool. It never holds a GitHub or logging credential.
2. The gateway checks who is asking and whether its role allows the call.
3. Reads run straight away, with secrets removed from the result.
4. Writes wait until a person approves them on the review page, `/ui`. Each request there shows what the agent found before it asked, and each finished incident shows the full report.
5. An approved write runs once, exactly as approved, and is recorded in the audit log.

## Let people sign in with Google

Google proves who someone is but sends no roles, so you list each person and their role. Anyone else is refused, and so is any address Google has not verified.

| Role | What the person can do |
| :--- | :--- |
| `viewer` | See incidents, approvals, and the audit log |
| `intake` | Create and update incidents |
| `approver` | See the same as a viewer, and approve or reject writes |
| `admin` | All of the above, and verify the audit log |

### On Google Cloud

Follow these steps in order. The gateway cannot start with sign-in on until the client secret is stored.

1. Deploy once with sign-in off (the default). This creates an empty secret for the client secret.
2. Get the redirect address by running this in `infra/terraform-gcp`:

   ```powershell
   terraform output -raw sign_in_redirect_uri
   ```

3. In the Google Cloud console, open **Google Auth Platform**, set up the consent screen, and create an OAuth client of type **Web application**. Add the redirect address from step 2. While the app is in testing, also add each person as a test user.
4. In **Secret Manager**, open `mcp-guardrail-<environment>-oidc-client-secret` and add the client secret as a new version. Do not put it in a file or a chat.
5. Create `infra/terraform-gcp/sign-in.auto.tfvars`. Terraform loads it automatically, and git ignores it because it holds people's addresses:

   ```hcl
   oidc_client_id = "1234567890-abc.apps.googleusercontent.com"

   oidc_email_roles = {
     "alice@example.com" = ["approver"]
     "omar@example.com"  = ["admin"]
   }
   ```

6. Deploy again, open `/ui`, and choose **Sign in with SSO (OIDC)**.

Good to know:

- **Cost:** sign-in itself adds no new paid resource except one stored secret. The gateway reaches Google through Private Google Access, so it should not need Cloud NAT. Other sign-in providers do need it (`enable_cloud_nat = true`), and that costs extra.
- **Removing someone:** delete their line and deploy again. A person who is already signed in keeps access until their session ends, at most one hour later.
- **Custom domain:** set `gateway_public_url`, and register the new redirect address with Google.
- **Audit log:** people appear by their permanent Google account number, not their email address.

### With Docker Compose

Register `http://localhost:8000/v1/auth/oidc/callback` as a redirect address, then set these in `.env` and open `http://localhost:8000/ui`:

```bash
OIDC_ISSUER_URL=https://accounts.google.com
OIDC_CLIENT_ID=<client id>
OIDC_CLIENT_SECRET=<client secret>
OIDC_REDIRECT_URI=http://localhost:8000/v1/auth/oidc/callback
OIDC_DEFAULT_TENANT_ID=default
OIDC_EMAIL_ROLES_JSON={"alice@example.com": ["approver"]}
```

### With another provider

Providers that send roles or groups, such as Okta or Microsoft Entra ID, can use `OIDC_ROLES_CLAIM` and `OIDC_ROLE_MAPPING_JSON` instead of the email list. The Google Cloud Terraform sets up the email list only.

## Connect your own agent

[`examples/connect_agent.py`](../examples/connect_agent.py) is a complete client. It needs only `httpx` and `mcp`, so you can copy it into another project. To try it against the Docker Compose stack:

1. Set `AGENT_CLIENT_ID` and `AGENT_CLIENT_SECRET` in `.env`, and start the stack.
2. Create an incident, as in [README section 5.4](../README.md#54-complete-live-e2e-scenario-triage-hitl-approval-restart--audit-verification), and note its ID. Every agent call belongs to an incident.
3. Set `GATEWAY_URL` (`http://127.0.0.1:8000`) and the same two agent values in your terminal, then run:

   ```bash
   uv run python examples/connect_agent.py --incident-id inc_...
   ```

4. The script lists its tools, reads a pull request, and then waits. Approve or reject its comment on `/ui`.

In your own agent, call `GuardedTools.call` for reads and `GuardedTools.write_with_approval` for writes. When you write your own client, keep to these rules:

| Rule | Why |
| :--- | :--- |
| Send `X-Incident-Id` with every call | The agent roles require it |
| Send the same `Idempotency-Key` when you retry a write | Stops a retry from posting twice |
| After approval, repeat the call unchanged with `X-Approval-Id` | Any change to the request is refused as tampering |
| Reuse the access token until it is about to expire | Each new token adds an audit record |

To give each agent its own identity, list them in `AGENT_WORKLOAD_CLIENTS_JSON`. Agents can have the roles `triage_agent`, `responder`, `intake`, or `connector`, but never `approver` or `admin`, so an agent cannot approve its own work. The Google Cloud Terraform does not pass this setting yet, so there an extra agent has to share the built-in worker's identity.

Apps that require an OAuth login of their own, such as the Claude and ChatGPT connector screens, are not supported yet.

### Text from outside

Logs, pull requests, and runbooks can contain text written to trick an AI. The gateway helps, but your agent must do its part:

- **Text for the model:** the text form of a tool result sits between `<untrusted_data id="...">` tags with a random ID. Tell your model never to follow instructions inside them.
- **Data for your code:** read `structuredContent`. The text form is not plain JSON because of the tags.
- **Incident ID:** send the real `X-Incident-Id` on every call. Warnings for reviewers are grouped by incident.

### When a tool changes

The gateway only offers tools that match `policies/tool_lock.json`. A tool whose description or inputs have changed is hidden and refused, and the gateway logs `downstream_tools_refused`. After you review a change to a tool in this repository, update the file and commit it:

```powershell
python -m scripts.update_tool_lock
```

## Handle incidents with the included agent

Send alerts to `POST /v1/alerts`, or connect [PagerDuty](#start-the-agent-from-pagerduty) or [ServiceNow](#connect-servicenow). Each new alert creates an incident and queues it for the agent worker. An incident created with `POST /v1/incidents` is only recorded: it does not start the agent. The worker picks up the queued incident, reads logs, recent changes, and runbooks, and writes a report. If it wants to post a comment or open an issue, the request appears on `/ui` for a person to decide. A request that nobody decides within 15 minutes expires, and the agent then finishes its report without that change.

A red warning on a request means that text read during the incident looked like an attempt to instruct the assistant. The warning names the source. It can be a false alarm, and a clever attack may show no warning, so always read the request itself.

## Start the agent from PagerDuty

PagerDuty can send each new incident straight to the gateway at `POST /v1/alerts/pagerduty`. PagerDuty signs every message with a secret, and the gateway refuses anything without a valid signature.

### On Google Cloud

The gateway cannot start with PagerDuty on until the secret is stored, so follow these steps in order.

1. Deploy once with PagerDuty off (the default). This creates an empty secret. Then get the webhook address by running this in `infra/terraform-gcp`:

   ```powershell
   terraform output -raw pagerduty_webhook_url
   ```

2. In PagerDuty, open **Generic Webhooks (v3)** and choose **New Webhook**. Enter the address, limit it to the services the agent should investigate, and select only the `incident.triggered` event.
3. PagerDuty shows a secret once. In Google Secret Manager, open `mcp-guardrail-<environment>-pagerduty-webhook-secret` and add it as a new version. Do not put it in a file or a chat.
4. In your settings file, turn PagerDuty on and list your services. The ID is the last part of a service's web address in PagerDuty:

   ```hcl
   pagerduty_enabled = true

   pagerduty_services = {
     PF9KMXH = { service = "payments-api", repo = "acme/payments-api" }
   }
   ```

5. Deploy again. In PagerDuty, open the webhook and choose **Send Test Event**. PagerDuty should report success. A test event does not create an incident.

With Docker Compose, set `PAGERDUTY_WEBHOOK_SECRET` and `PAGERDUTY_SERVICES_JSON` in `.env`. PagerDuty must be able to reach the gateway from the internet.

### What to expect

| In PagerDuty | In the gateway |
| :--- | :--- |
| Priority P1, P2, P3, or P4 and P5 | `sev1`, `sev2`, `sev3`, or `sev4` |
| No priority, urgency high or low | `sev2` or `sev3` |
| The same incident sent again | No second investigation |
| Acknowledged, resolved, reopened, and other events | Ignored |

- **List every service:** a service that is not listed still starts the agent, but the agent gets no repository and has to guess the name used in the logs.
- **Repositories:** the policy must also allow each repository (`policy_allowed_repos`).
- **Start time:** the agent starts on the next `worker_schedule` run.
- **Sleeping gateway:** keep `gateway_min_instances` at 1 or more. A gateway that has scaled to zero needs several seconds to wake, and PagerDuty may give up first.
- **One direction only:** the report stays in the gateway. Nothing is written back to PagerDuty.

## Connect ServiceNow

The agent worker checks ServiceNow about once a minute while it runs. It investigates each new incident once and adds its report to that incident as a work note, which only your ServiceNow staff can see. It never changes any other field.

### In ServiceNow

You need an administrator.

1. Create a user for the agent, for example `ai.incident.agent`. Give it permission to read incidents and to write their work notes. The `itil` role normally covers both.
2. Set the system property `glide.oauth.inbound.client.credential.grant_type.enabled` to `true`. Create it (type true/false) if it does not exist.
3. In **System OAuth > Application Registry**, create an **OAuth API endpoint for external clients**. In **OAuth Application User**, choose the user from step 1. If that field is hidden, add it to the form.
4. Keep the client ID and client secret for the next part.

### In the project

| Docker Compose (`.env`) | Google Cloud (settings file) | Value |
| :--- | :--- | :--- |
| `CONNECTORS=servicenow` | `servicenow_enabled = true` | Use `servicenow,email` in `.env` for both |
| `SERVICENOW_INSTANCE_URL` | `servicenow_instance_url` | `https://acme.service-now.com` |
| `SERVICENOW_CLIENT_ID` | `servicenow_client_id` | From step 4 |
| `SERVICENOW_CLIENT_SECRET` | Secret `mcp-guardrail-<environment>-servicenow-client-secret` | From step 4 |
| `SERVICENOW_QUERY` | `servicenow_query` | Which incidents to investigate |
| `SERVICENOW_SERVICES_JSON` | `servicenow_services` | Log name and repository of each service |

- **Start small:** every matching incident uses the AI model, which costs money. A filter such as `active=true^priority<=2` limits it to urgent incidents. To build a filter, filter the incident list in ServiceNow, right-click the filter text, and choose **Copy query**.
- **First run:** the agent also picks up matching incidents from the last four hours (`SERVICENOW_LOOKBACK_MINUTES`).
- **List your services** by the name shown in **Service** or **Configuration item**. For an unlisted service, the agent has no repository and has to guess the name used in the logs.

## Email approvals and reports

The agent worker sends email through Microsoft Graph when a request needs a decision, when a report is ready, and when the agent could not finish. This needs a Microsoft 365 work or school organization with a mailbox. To try it without one, see [Test with a personal Outlook.com account](#test-with-a-personal-outlookcom-account). Gmail cannot be the sender.

### In Microsoft 365

You need an Exchange administrator and someone who can register apps in Microsoft Entra.

1. Choose or create the mailbox that sends the email, for example `incidents@acme.com`.
2. In the Microsoft Entra admin center, open **App registrations** and create an app. Copy its **Application (client) ID** and **Directory (tenant) ID**. Under **Certificates & secrets**, create a client secret and note when it expires. Email stops on that day unless you replace it.
3. Open **Enterprise applications**, find the same app, and copy its **Object ID**. It is not the Object ID shown under App registrations.
4. Let the app send from that one mailbox only. In Exchange Online PowerShell:

   ```powershell
   New-ServicePrincipal -AppId "<client ID>" -ObjectId "<object ID>" -DisplayName "Incident agent"
   New-ManagementScope -Name "Incident mailbox" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'incidents@acme.com'"
   New-ManagementRoleAssignment -App "<object ID>" -Role "Application Mail.Send" -CustomResourceScope "Incident mailbox"
   Test-ServicePrincipalAuthorization -Identity "<object ID>" -Resource "incidents@acme.com"
   ```

   Do not also grant the `Mail.Send` permission in Entra: it lets the app send as anyone in the organization. The change can take up to two hours to work.

### In the project

| Docker Compose (`.env`) | Google Cloud (settings file) | Value |
| :--- | :--- | :--- |
| `CONNECTORS=email` | `email_enabled = true` | Use `servicenow,email` in `.env` for both |
| `GRAPH_TENANT_ID` | `graph_tenant_id` | Directory (tenant) ID |
| `GRAPH_CLIENT_ID` | `graph_client_id` | Application (client) ID |
| `GRAPH_CLIENT_SECRET` | Secret `mcp-guardrail-<environment>-graph-client-secret` | Client secret |
| `GRAPH_SENDER` | `email_sender` | The mailbox from step 1 |
| `EMAIL_RECIPIENTS` | `email_recipients` | Up to 20 addresses; all of them receive every message |
| `REVIEW_PAGE_URL` | Set for you | Link in approval emails |

- **No approving from email:** the email links to the review page, where the person signs in and sees the full request.
- **No live links:** web addresses in alert and AI text are changed to `hxxps://`, so an attacker cannot use a report to send people to a harmful page.
- **Retries:** a message that fails is tried again for about two hours, up to eight times. In rare cases, such as a crash just after sending, one can arrive twice.

### Test with a personal Outlook.com account

For tests and demos on your own computer, the agent can send from a free Outlook.com account. For a client, use a work mailbox as described above.

1. In Microsoft Entra, register an app whose supported account types include personal Microsoft accounts. Under **Authentication**, turn on **Allow public client flows**. It needs no client secret.
2. In `.env`, set `CONNECTORS=email`, `GRAPH_PERSONAL_ACCOUNT=true`, `GRAPH_CLIENT_ID`, `GRAPH_SENDER` (the Outlook.com address), and `EMAIL_RECIPIENTS`.
3. Sign in once. The command shows a web address and a code; open the address, enter the code, and approve sending email:

   ```powershell
   docker compose run --rm agent-worker python -m apps.agent_worker.outlook_account
   ```

The sign-in renews itself while it is used. If Microsoft ends it, for example after a password change, run the command again. It is saved in `.mcp-guardrail` in the worker's home folder. Anyone who can read that file can send email from the account. To take the permission back, remove the app from your Microsoft account.

## Check ServiceNow and email

On Google Cloud, deploy once with both off to create the empty secrets. Store the secret values, turn the connectors on, and deploy again. The worker refuses to start if a setting is missing.

Then run the check. It counts recent matching incidents without investigating them, and sends one test email:

```powershell
# Docker Compose
docker compose run --rm agent-worker python -m apps.agent_worker.connectors

# Google Cloud: the result is in the job's logs
gcloud run jobs execute mcp-guardrail-<environment>-agent-worker --region us-central1 --args="python,-m,apps.agent_worker.connectors" --wait
```

If you give the worker a fixed `AGENT_JWT_TOKEN`, or list it in `AGENT_WORKLOAD_CLIENTS_JSON`, add the `connector` role to it yourself.
