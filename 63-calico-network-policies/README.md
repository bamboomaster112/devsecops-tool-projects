# 63 · NetworkPolicies with Calico: Default Deny, Then Allow

> Without a NetworkPolicy every pod in a cluster can reach every other pod, in every namespace. This project puts a stand-in database in a production namespace with two clients and a sandbox namespace next to it, and tests who reaches the database after each change: nothing, a default deny, one allow rule, a rule someone adds during an incident that opens it to everyone again, and finally a Calico GlobalNetworkPolicy that keeps the sandbox out of production whatever a namespace's own policies say.

| | |
|---|---|
| Tool | Kubernetes NetworkPolicy, Calico v3.33.1 (GlobalNetworkPolicy), kind 1.37 |
| Run | `./63-calico-network-policies/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 9; the Calico CNI installed by `lib/kind.sh` |
| Result | 7 checks |

## Did you know?

- NetworkPolicies are enforced by the network plugin, not by Kubernetes. On a CNI without policy support they are accepted by the API and do nothing.
- Kubernetes NetworkPolicies only allow. Once a pod is selected by any policy, traffic that no policy allows is dropped, and every policy that selects the pod adds to what is allowed.
- Calico shows each Kubernetes NetworkPolicy to its engine with order 1000. A Calico policy with a lower order runs first, and its `Deny` is final.
- `Pass` in a Calico policy skips the rest of that tier and hands the packet to the next one, here the namespace's own NetworkPolicies.

## The idea

| Step | What happens |
|---|---|
| 0 | `kbx63` (label `env=prod`): `db` on port 5432, `api`, `web`. `kbx63-sandbox` (`env=sandbox`): `experiment` |
| 1 | No policy: api, web and the sandbox pod all reach the database |
| 2 | `default-deny-ingress` in `kbx63`: nobody does |
| 3 | `allow-api-to-db`: only api, on port 5432 |
| 4 | `allow-db-from-anywhere`, added "to make it work": everyone again, the sandbox included |
| 5 | The Calico GlobalNetworkPolicy `kbx63-sandbox-never-reaches-prod`: the sandbox is denied, api and web still get through the namespace's rules |

## Files

- `app.yaml`: the two namespaces with their `env` labels, the `db` pod (busybox `httpd` answering on 5432 with one line) and its Service, and the three client pods.
- `default-deny.yaml`: the policy `default-deny-ingress`: every pod in `kbx63` selected, no ingress allowed.
- `allow-api-to-db.yaml`: ingress to `app=db` from `app=api` on 5432.
- `too-broad.yaml`: ingress to `app=db` on 5432 from `namespaceSelector: {}`, meaning every namespace.
- `guardrail.yaml`: the GlobalNetworkPolicy: order 100, selects namespaces with `env == 'prod'`, denies sources in `env == 'sandbox'` namespaces and passes everything else on.
- `run.sh`: applies them in order and asks each client to fetch from `db.kbx63.svc.cluster.local:5432` with a 3-second timeout. On a busy node DNS and Calico can take a little longer to settle, so each reading is retried a few times, 4 seconds apart, before it counts.

## Walkthrough

### Step 0 and 1: Flat by default

All four pods start on the kind node. Before any policy, api, web and `kbx63-sandbox/experiment` get the database's answer. The sandbox, where anyone can try anything, talks to production's database.

### Step 2: Default deny

A policy that selects every pod in `kbx63` and allows no ingress turns the namespace from open to closed. All three clients time out.

### Step 3: One allow rule

`allow-api-to-db` lets pods labelled `app=api` reach pods labelled `app=db` on port 5432. Now only api gets through; web and the sandbox still time out.

### Step 4: The rule nobody reviewed

During an incident someone adds `allow-db-from-anywhere`: port 5432 from every namespace. Policies add up, so the careful rule from step 3 does not matter any more: web and the sandbox are back in.

### Step 5: A guardrail the namespace cannot undo

The platform team adds a Calico GlobalNetworkPolicy:

| Rule | Effect |
|---|---|
| `order: 100` | evaluated before every Kubernetes NetworkPolicy (order 1000) |
| `namespaceSelector: env == 'prod'` | applies to every pod in a production namespace |
| `Deny` from `env == 'sandbox'` | sandbox traffic stops here, whatever comes later |
| `Pass` | all other traffic goes on to the namespace's own policies |

With the broad rule still in place, the sandbox times out while api and web still reach the database through the namespace's own rules.

## Results

- The same three clients tested after each of five changes, with the reachability table in the log.
- A namespace policy that can be undone by one bad rule, and a cluster policy that cannot.
- One to two minutes once the cluster is up.

## How this makes you safer

- Default deny turns "everything can talk" into a list of paths someone decided on.
- A guardrail owned by the platform team keeps the boundaries that must never move, even when a namespace adds a careless rule.
- Testing reachability after each change shows what a policy really does, not what its name says.

## Try this next

1. Add an egress default deny to `kbx63` and find out why DNS stops working until you allow port 53 to `kube-system`.
2. Change the guardrail's `Pass` to `Allow` and see why that would skip the namespace's own policies.
3. Use `calicoctl` or Calico's flow logs to see the denied connections.
4. Turn the guardrail into a Calico `StagedGlobalNetworkPolicy` to see what it would deny before enforcing it.
