# n8n demo agent (signed requests to AgentRoads)

The gateway verifies an Ed25519 signature over the **exact body bytes** you send,
so in n8n you sign the string you send. No canonical-JSON rules to match.

## One-time: make a key and register it
Run once on your laptop (inside the project, venv active):

    python -c "from sdk.agentroads_sdk import AgentRoads; AgentRoads.load_or_create('http://127.0.0.1:8000','n8n_agent_01','n8n Agent')"

The private key is saved at `.agentroads/n8n_agent_01.key`. Put its hex value in an n8n credential / Set node
(never in a public workflow). Then grant it permissions in the dashboard.

## Workflow
1. **Code node** (JavaScript) - builds + signs the request:

```js
const crypto = require('crypto');
const PRIV_HEX = $json.private_key_hex;           // from your credential / Set node
const AGENT_ID = 'n8n_agent_01';

const payload = {
  action: 'api_call',
  merchant: 'crustdata',
  amount: 30,
  currency: 'CREDITS',
  intent_summary: 'Research a company from n8n',
  params: { domain: 'retool.com' },
  nonce: crypto.randomUUID().replace(/-/g, ''),
  timestamp: Math.floor(Date.now() / 1000),
};
const body = JSON.stringify(payload);

// raw 32-byte Ed25519 seed -> PKCS8 DER
const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(PRIV_HEX, 'hex')]);
const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
const signature = crypto.sign(null, Buffer.from(body), key).toString('hex');

return [{ json: { body, signature, agent_id: AGENT_ID } }];
```

2. **HTTP Request node**
   - Method: POST, URL: `https://YOUR-GATEWAY/v1/execute`
   - Headers: `X-Agent-ID = {{$json.agent_id}}`, `X-Signature = {{$json.signature}}`
   - Body Content Type: **Raw**, Content-Type `application/json`, Body: `{{$json.body}}`
   - Turn on "Never Error" / "Include response status" so 202 and 403 are readable.

3. If the response is HTTP 202 (`NEEDS_APPROVAL`), add a **Wait** node and poll
   `GET /v1/status/{log_id}` with header `X-Agent-ID` until `status` is not `PENDING`.

Note: `require('crypto')` must be allowed in your n8n Code node. If your n8n plan blocks it,
run the Python demo agent instead (`python -m agent_client.demo_agent`) and show n8n only for the notification step.
