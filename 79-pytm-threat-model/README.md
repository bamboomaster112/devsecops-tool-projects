# 79 · pytm: A Threat Model as Python Code

> A threat model usually lives in a diagram tool and a spreadsheet, and goes stale the week after the workshop. OWASP pytm keeps it in a Python file next to the code: actors, servers, processes, data stores, trust boundaries and the data flowing between them. From that file it draws the data flow diagram and lists the threats from its library that nothing in the model answers. This project models a small checkout system three times, as it is, scoped with written assumptions, and hardened with the controls the team commits to, and watches 171 threats become 8 decisions.

| | |
|---|---|
| Tool | OWASP pytm 1.4.1 (in its own virtual environment), Graphviz 2.43 |
| Run | `./79-pytm-threat-model/run.sh` |
| Builds on | New in Series 2; the YAML-based counterpart is [project 80](../80-threagile-yaml-risks) |
| Result | 6 checks |

## Did you know?

- pytm's threat library has more than 100 threats, most of them taken from MITRE's CAPEC attack patterns. Each one is a rule over the model's attributes, such as "a flow that carries credentials and is not encrypted".
- A threat in pytm's output is a question, not a bug: it says that nothing in the model claims to stop it.
- In pytm 1.4, a data flow takes its encryption and protocol from the element it reaches: declare TLS on the server, not only on the arrow.
- An `Assumption` with `exclude=[...]` removes threats from an element and keeps the reason in the model, where a reviewer sees it in the same pull request as the code change.

## The idea

| Step | What happens |
|---|---|
| 0 | `checkout.py`: a customer on the internet, a web app in a DMZ, a payment service, an orders database and a receipt mailer inside, a card processor outside; card numbers (SECRET), orders (RESTRICTED, PII) and a session cookie; the diagram drawn with Graphviz |
| 1 | As is: 171 threats, 21 of them Very High, most on the web app and the card processor |
| 2 | Scoped: four written assumptions (no XML, no PHP, no Windows registry, no LDAP) and the card processor out of scope: 120 threats |
| 3 | Hardened: TLS 1.2+ everywhere, validation and encoding, authentication and authorization, session and CSRF controls, encryption at rest: 8 threats left, none Very High |

## Files

- `checkout.py`: the model. The environment variable `KBX_MODEL` picks `as-is`, `scoped` or `hardened`; the scoped and hardened parts are blocks of code a reviewer can read line by line.
- `tm_report.py`: summarises pytm's JSON output: counts by severity and element, the Very High threats, and what changed between two versions of the model.
- `run.sh`: draws the diagram, runs the three versions and checks that each step removes threats for a stated reason.

## Walkthrough

### Step 0: The model and its diagram

```python
web = Server("Web app", inBoundary=dmz, OS="Linux", protocol="HTTP", port=80)
orders = Datastore("Orders DB", inBoundary=internal, isSQL=True, storesPII=True, storesSensitiveData=True)
card = Data("Card number", classification=Classification.SECRET, isPII=True)
Dataflow(web, payments, "Charge request", protocol="HTTP", dstPort=8080, data=card)
```

`python checkout.py --dfd | dot -Tpng` draws four trust boundaries, six elements and five numbered flows into `out/dfd.png`.

### Step 1: As is

171 threats: 21 Very High, 68 High, 73 Medium, 7 Low, 2 Very Low. The web app has 45, the card processor 44, the payment service 34. The Very High ones on the web app read like a pentest checklist: command execution through SQL injection, path traversal, malicious file uploads, XSS, session hijacking. With defaults everywhere, the model claims no defences, so every threat that fits is listed.

### Step 2: Scoped, with reasons

| Threats | Excluded because |
|---|---|
| INP19, INP21, INP22, INP34 (XML and SOAP) | No XML or SOAP anywhere: all APIs are JSON |
| INP16 (PHP remote file inclusion) | No PHP: Python services only |
| AC08 (registry manipulation) | Linux containers, no Windows registry |
| INP09 (LDAP injection) | Customers sign in with the shop's own accounts |

The card processor is set to `inScope=False`: its servers are the provider's responsibility under its PCI DSS attestation, while the flow to it stays in the model. 171 becomes 120, and a reviewer who disagrees argues with one line of code, not with a spreadsheet.

### Step 3: Hardened

The hardened block declares what the team commits to: TLS only on every service with TLS 1.2 as the minimum, input validation and output encoding, authentication and authorization on every service, strong session ids, CSRF tokens, encryption at rest for the orders database, and every channel approved for card data. 120 becomes 8:

| Severity | Threat | Where |
|---|---|---|
| High | AC23 Credentials Disclosure | Checkout form |
| Medium | DE01 Interception, AC05 Content Spoofing | Checkout form |
| Medium | DE03 Sniffing Attacks | Checkout form, Charge request, Authorize card, Save order, Send receipt |

What is left are decisions, not gaps: DE03 asks for a VPN on top of TLS, and the checkout form starts in a browser the shop does not control. Each gets a written acceptance or another control. Every control declared in the model is a claim about the code; the review is where someone checks it is true.

## Results

- A data flow diagram and three threat lists generated from one Python file, in `out/`.
- 171 threats as is, 120 once scoped with reasons, 8 once hardened, no Very High left.
- Under 20 seconds.

## How this makes you safer

- The threat model changes in the same pull request as the architecture, so it stays current.
- Every excluded threat has its reason next to it, so the exclusion can be challenged.
- The remaining threats are a short list of decisions someone signs off, instead of a 171-line spreadsheet nobody reads.

## Try this next

1. Add a "Refund service" with a flow from the web app and see which threats it brings in.
2. Remove `implementsCSRFToken` from the hardened block and find the threat that comes back.
3. Run `python checkout.py --report <template>` with the basic template from pytm's repository (`docs/basic_template.md`) to produce a Markdown report for the design review.
4. Model the same system in Threagile ([project 80](../80-threagile-yaml-risks)) and compare the two lists.
