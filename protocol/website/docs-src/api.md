# Use it from any program

`timp up` is a **proxy**: a small server on your computer that speaks the OpenAI interface. Your program talks to it. The proxy picks a provider, checks it, and pays.

## Start the proxy

Set up `timp` as in [Ask your first question](quickstart.html). Then:

```
export TIMP_RPC_URL=https://mainnet.base.org
export TIMP_MARKET_POLICY=policy.json
timp up --private-key-file key
```

You should see `TIMP Auto-Pilot Proxy ready`, then two `export` lines. They hold the address, `http://127.0.0.1:8787/v1`, and a token that is new at each start. Use the token as the API key in your program.

To keep the same token, choose one yourself before you start:

```
export TIMP_PROXY_TOKEN=$(openssl rand -hex 32)
timp up --private-key-file key
```

## Send a request

In a second terminal, set `OPENAI_BASE_URL` and `OPENAI_API_KEY` to the values that the proxy printed. Put a model name in place of `MODEL`.

```
curl "$OPENAI_BASE_URL/chat/completions" \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: my-first-request" \
  -d '{"model": "MODEL", "messages": [{"role": "user", "content": "Hello"}]}'
```

You get a normal OpenAI answer. The headers `x-timp-charge`, `x-timp-job` and `x-timp-channel` give the cost in millionths of a USDC and two references. Most OpenAI libraries work if you give them the same address and key.

## What the proxy offers

| Path | What it does |
| --- | --- |
| `/v1/chat/completions` | Chat answers, with function tools and streaming |
| `/v1/responses` | The Responses interface. The answer comes in one piece |
| `/v1/models` | The models that you can ask |
| `/timp/proof` | What was checked about the providers in use |

Only text is accepted, not images, audio or files. A field that would change the answer and is not supported, such as `stop` or `response_format`, is refused before anything is paid. An answer is at most about 4,000 tokens or 32 KB, reasoning included. A request without `max_tokens` gets 1,024.

## Streaming

Add `"stream": true` to see the text while the model writes it.

- Trust the text only when the finish reason arrives. That is when your program has compared the text with the provider's signature.
- If the stream ends with an `error` event, there is no `[DONE]`, and the text is not proven.
- The cost comes in the last event, as `timp.actual_charge`.
- Close the connection to stop. You pay for the prompt and the words written so far. An answer that you stop early pays the full price for the prompt, and never more than the amount that you authorized.

## Retry without paying twice

An **idempotency key** is a name that you give a request. Send `Idempotency-Key` with every request, and repeat a lost request with the same name. You get the same answer for the same payment.

- Use a new name for a new question.
- Without a name, do not repeat a request that failed with `x-should-retry: false`. It may be paid already.
- On `authorization_expired`, the old request was never paid. A new name makes a new paid request.

## Web pages and alerts

No web page can use the proxy unless you allow its address:

```
timp up --private-key-file key --allow-origin https://example.com
```

Set `TIMP_ALERT_WEBHOOK_URL` to an address that receives a message when your money is low or no provider can be found.
