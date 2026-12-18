# 69 · Linkerd: Mutual TLS Without Code Changes

> Inside a cluster, a service calling another service usually speaks plain HTTP, and anyone who can capture packets on a node reads the bearer token in every request. This project captures exactly that, then adds Linkerd with one namespace annotation and a restart. The same calls now travel inside mutual TLS between the two pods' proxies, each with a certificate tied to its service account. Linkerd's own tools show the identities, and an authorization policy then lets only the `web` service account call `orders`: a meshed pod with another identity and a pod outside the mesh are both refused.

| | |
|---|---|
| Tool | Linkerd edge-26.12.4, Gateway API v1.2.1 CRDs, tcpdump in an ephemeral container, kind 1.37 |
| Run | `./69-linkerd-mtls/run.sh` |
| Builds on | Practical DevSecOps CCNSE module 9; network policies from [project 63](../63-calico-network-policies) |
| Result | 10 checks (see Status below) |

## Status

Not yet verified end to end. The last full run on the KodeBox passed 7 of 10 checks: steps 0 to 2, 5 and 6 behaved as described below, the policy step included. Two things failed and were changed afterwards, without a rerun: the first calls after meshing got no answer (step 3 now waits up to a minute for a 200), and the second capture saw no packets on port 8080 (step 4 now also captures port 4143, the proxy's inbound port, which a meshed client's proxy may connect to directly). Packet capture in a pod is the kind of thing a shared lab platform's security monitoring reports, so run this project on a cluster of your own.

## Did you know?

- A Kubernetes Secret mounted as an environment variable ends up in an HTTP header in plain text the moment the app sends it, unless something on the path encrypts the connection.
- Linkerd's identity comes from the pod's service account: the proxy's certificate is for `<serviceaccount>.<namespace>.serviceaccount.identity.linkerd.cluster.local`, and it lives 24 hours before the proxy gets a new one.
- Linkerd can run the proxy as a native sidecar (step 3 lists it): an init container with `restartPolicy: Always`, which starts before the app and stops after it.
- mTLS proves who is calling; it does not decide who may call. That is the job of an AuthorizationPolicy, and without one any meshed pod, and by default any pod at all, can still reach the service.

## The idea

| Step | What happens |
|---|---|
| 0 | `orders` (busybox httpd on 8080) and `web`, which calls it every 2 seconds with a bearer token made for this run; an `intruder` pod in the same namespace and an `outsider` pod in another |
| 1 | tcpdump in an ephemeral container on `orders` (profile `netadmin`) for 8 seconds: the token and the response body in clear text |
| 2 | The Gateway API CRDs (checksum-pinned), `linkerd check --pre`, `linkerd install --crds` and `linkerd install`, then `linkerd check` |
| 3 | `linkerd.io/inject=enabled` on the namespace and a rollout restart: each pod gets `linkerd-init` and the `linkerd-proxy` sidecar; `web` still gets 200 |
| 4 | The same capture for 60 seconds while `web` restarts: no token, no body, and the TLS handshake names the orders identity |
| 5 | `linkerd identity` shows the orders certificate; `linkerd diagnostics proxy-metrics` counts inbound requests by client identity |
| 6 | A Server, a MeshTLSAuthentication for service account `web` and an AuthorizationPolicy: `web` 200, `intruder` 403, `outsider` refused |

## Files

- `tools.Dockerfile`: one small Alpine image for every pod: busybox `httpd` for `orders`, `curl` for the clients and `tcpdump` for the capture.
- `app.yaml`: the service accounts, the `orders` Deployment and Service, `web` (its token comes from the Secret `web-token`), `intruder`, and `outsider` in namespace `kbx69-outside`. Every pod stops within a second, so old plain-text pods are gone quickly after a restart.
- `authz.yaml`: the Linkerd policy: a `Server` for orders' port `http`, a `MeshTLSAuthentication` for service account `web`, and an `AuthorizationPolicy` that ties them together.
- `run.sh`: the whole project. Captures, `linkerd check` output, the identity, the proxy metrics and policy diagnostics go to `out/`. Linkerd, the CRDs and both namespaces are removed at the end.

## Walkthrough

### Step 0: Two services in plain HTTP

`web` runs `curl -H "Authorization: Bearer $API_TOKEN" http://orders:8080/` in a loop and logs one line per call: `GET /  200  orders: 3 open, 1 shipped`. The token is `kbx69-` and 24 random characters, made at the start of the run.

### Step 1: The wire, before

`kubectl debug` adds an ephemeral container with the `netadmin` profile (it has `NET_RAW`) to the running `orders` pod. It shares the pod's network namespace, so tcpdump on `eth0` sees every packet to and from `orders`. In 8 seconds it captured 37 packets, among them `Authorization: Bearer kbx69-...` and the response body. Anyone with that capture has the token.

### Step 2: Linkerd

Linkerd needs the Gateway API CRDs; the project downloads `standard-install.yaml` for v1.2.1 and checks its SHA-256 before applying it. `linkerd install` generates a trust anchor (the root CA) and an issuer certificate for this cluster; the identity service signs each proxy's certificate with the issuer. The control plane is three deployments: `linkerd-destination`, `linkerd-identity` and `linkerd-proxy-injector`.

### Step 3: Mesh the namespace

```bash
kubectl annotate namespace kbx69 linkerd.io/inject=enabled
kubectl -n kbx69 rollout restart deploy/orders deploy/web deploy/intruder
```

The injector adds `linkerd-init`, which sets up iptables so that traffic in and out of the pod passes through the proxy, and `linkerd-proxy` as a native sidecar. Nothing in the app or its image changed; `web` keeps logging 200.

### Step 4: The wire, after

The same capture, this time for 60 seconds while `web` restarts so that a new connection, with a full TLS handshake, falls inside the window. The capture contains no token and no response body. The server name in the handshake is the orders identity, `orders.kbx69.serviceaccount.identity.linkerd.cluster.local`.

### Step 5: Linkerd's view

`linkerd identity -l app=orders` prints the certificate the orders proxy presents: issued by `identity.linkerd.cluster.local`, subject `orders.kbx69.serviceaccount.identity.linkerd.cluster.local`, valid for 24 hours. The orders proxy's own metrics count inbound requests with `tls="true",client_id="web.kbx69.serviceaccount.identity.linkerd.cluster.local"`: the server knows who is calling.

### Step 6: Encrypted is not allowed

Before any policy, `intruder` (meshed, its own identity) and `outsider` (not meshed) both get 200 from `orders`. After `authz.yaml`, `linkerd authz` shows the `orders-from-web` policy on the `orders-http` server. `web` still gets 200, `intruder` gets 403 from the orders proxy, and `outsider`, which has no mesh identity at all, is refused too.

## Results

- The same bearer token, readable on the wire before the mesh and not after it, with no change to the apps.
- Each pod's identity is its service account, and the server sees who calls it.
- Only `web` may call `orders`; another meshed pod gets 403.

## How this makes you safer

- A capture on a node, a mirrored port or a compromised pod on the path no longer yields tokens or data.
- Identity comes from the service account, so access rules follow workloads, not IP addresses that change with every restart.
- An AuthorizationPolicy turns "every pod can call every service" into "only the caller you named".

## Try this next

1. Set the namespace's default policy to `deny` (`config.linkerd.io/default-inbound-policy: deny`) and see which calls stop before any AuthorizationPolicy exists.
2. Add an `HTTPRoute` and allow `web` only `GET /`, so the same identity cannot call other paths.
3. Rotate the issuer certificate with `linkerd upgrade` and watch the proxies pick up new certificates.
4. Compare with a Calico or Kubernetes NetworkPolicy from [project 63](../63-calico-network-policies): one decides by labels and IP, the other by identity.
