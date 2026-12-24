#!/usr/bin/env python3
"""Architecture-conformance tests for deploy/k8s.

These encode the non-negotiable platform requirements so a refactor cannot
silently drop one (heap clamp, memory_lock, mTLS, compression, sidecar, ports).
Run: python3 -I tests/test_manifests.py   (exit 0 = all invariants hold)
"""
import glob
import os
import sys

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "deploy", "k8s")
FAILURES = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILURES.append(msg)


def load(subdir):
    docs = []
    for path in sorted(glob.glob(os.path.join(ROOT, subdir, "*.yaml"))):
        if os.path.basename(path) == "kustomization.yaml":
            continue
        with open(path, encoding="utf-8") as fh:
            docs.extend(d for d in yaml.safe_load_all(fh) if d)
    return docs


def find(docs, kind, name=None):
    return [d for d in docs if d.get("kind") == kind and (name is None or d["metadata"]["name"] == name)]


def env_map(container):
    return {e["name"]: e.get("value") for e in container.get("env", [])}


def check_site(site):
    print(f"[{site}] OpenSearch site")
    docs = load(site)
    ns = f"defsiem-{site}"
    sts = find(docs, "StatefulSet", f"opensearch-{site}")
    check(len(sts) == 1, f"{site}: StatefulSet opensearch-{site} exists")
    if not sts:
        return docs
    sts = sts[0]
    check(sts["metadata"].get("namespace") == ns, f"{site}: StatefulSet is in namespace {ns}")
    check(sts["spec"]["replicas"] == 3, f"{site}: 3 OpenSearch nodes")
    os_c = next(c for c in sts["spec"]["template"]["spec"]["containers"] if c["name"] == "opensearch")
    env = env_map(os_c)
    check(env.get("OPENSEARCH_JAVA_OPTS") == "-Xms512m -Xmx512m", f"{site}: heap clamped to -Xms512m -Xmx512m")
    check(env.get("bootstrap.memory_lock") == "true", f"{site}: bootstrap.memory_lock=true")
    check(env.get("transport.compress") == "true", f"{site}: transport compression enabled")
    for key in ("plugins.security.ssl.transport.pemcert_filepath",
                "plugins.security.ssl.transport.pemkey_filepath",
                "plugins.security.ssl.transport.pemtrustedcas_filepath"):
        check(bool(env.get(key)), f"{site}: mTLS transport setting {key}")
    check(env.get("DISABLE_INSTALL_DEMO_CONFIG") == "true", f"{site}: demo certificates disabled")
    image = os_c["image"]
    check(":" in image and not image.endswith(":latest"), f"{site}: OpenSearch image is pinned ({image})")

    svcs = find(docs, "Service")
    headless = [s for s in svcs if s["spec"].get("clusterIP") == "None"]
    check(len(headless) == 1, f"{site}: exactly one headless Service")
    ports = {p["port"] for p in headless[0]["spec"]["ports"]} if headless else set()
    check(9300 in ports, f"{site}: headless Service publishes transport 9300")

    netpols = find(docs, "NetworkPolicy")
    check(len(netpols) >= 1, f"{site}: NetworkPolicy restricts traffic")
    check(len(find(docs, "PodDisruptionBudget")) == 1, f"{site}: PodDisruptionBudget present")
    return docs


def main():
    dc = check_site("dc")
    dr = check_site("dr")

    print("[dc] external API + Dashboards")
    nodeports = [s for s in find(dc, "Service") if s["spec"].get("type") == "NodePort"]
    api = [s for s in nodeports if any(p["port"] == 9200 for p in s["spec"]["ports"])]
    check(len(api) == 1, "dc: REST API exposed via NodePort")
    check(len(find(dc, "Deployment", "opensearch-dashboards")) == 1, "dc: OpenSearch Dashboards Deployment")
    print("[dr] isolation")
    check(not [s for s in find(dr, "Service") if s["spec"].get("type") == "NodePort"], "dr: no NodePort (internal only)")

    print("[defsiem] Manager + Agent")
    app = load("defsiem")
    mgr = find(app, "Deployment", "defsiem-manager")
    check(len(mgr) == 1, "Manager Deployment exists")
    if mgr:
        pod = mgr[0]["spec"]["template"]["spec"]
        names = [c["name"] for c in pod["containers"]]
        check(any("fluent" in n for n in names), "Fluent Bit runs as a sidecar in the Manager pod")
        shared = [v["name"] for v in pod.get("volumes", []) if "emptyDir" in v]
        mounts = [{m["name"] for m in c.get("volumeMounts", [])} for c in pod["containers"]]
        check(any(all(v in m for m in mounts) for v in shared), "Manager and sidecar share an emptyDir volume")
        check(any(m.get("mountPath") == "/var/defsiem/logs/alerts"
                  for c in pod["containers"] for m in c.get("volumeMounts", [])),
              "alerts volume mounted at /var/defsiem/logs/alerts")
    check(not find(app, "DaemonSet"), "no Fluent Bit DaemonSet")
    msvc = find(app, "Service", "defsiem-manager")
    check(bool(msvc) and any(p["port"] == 1514 and p.get("protocol", "TCP") == "TCP"
                             for p in msvc[0]["spec"]["ports"]), "Manager Service exposes 1514/TCP")
    check(len(find(app, "Deployment", "defsiem-agent")) == 1, "Agent Deployment exists")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} invariant(s) violated.")
        return 1
    print("All architecture invariants hold.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
