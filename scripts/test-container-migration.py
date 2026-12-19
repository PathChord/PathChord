#!/usr/bin/env python3
"""Linux amd64 migration rehearsal against two local candidate role images.

Fetch the signed native baseline and matching binary archives, then run here:

gh release download v0.2.0 -D target/container-migration -p '*.apk' \
  -p 'pathchord-*-x86_64-unknown-linux-musl.tar.gz' -p SHA256SUMS
python3 scripts/test-container-migration.py target/container-migration

All service addresses use temporary loopback ports. Docker named volumes hold
fixture state, resources and backups. No host packages or services are changed.
"""

import argparse
import json
import os
import runpy
import shutil
import subprocess
import tempfile
import threading
import uuid
from contextlib import ExitStack
from pathlib import Path

from container_fixture import LOOPBACK, ROOT, check, port, resource, run

subscription = runpy.run_path(str(ROOT / "scripts/test-container-ingress-subscription.py"))
ROLES = ("egress", "ingress")


def images(stack, assets, directory, project, role):
    native, previous = (f"{project}-{role}:{tag}" for tag in ("native", "previous"))
    context = directory / role
    context.mkdir()
    apk = f"pathchord-{role}d-0.2.0-r0.apk"
    archive = f"pathchord-{role}-x86_64-unknown-linux-musl.tar.gz"
    shutil.copy(ROOT / "packaging/alpine/pathchord-alpine.rsa.pub", context)
    shutil.copy(assets / apk, context)
    (context / "Dockerfile").write_text(f"""FROM alpine:3.25
COPY pathchord-alpine.rsa.pub /etc/apk/keys/
COPY {apk} /tmp/
RUN apk add --no-cache /tmp/{apk}
USER pathchord
ENTRYPOINT ["pathchord-{role}d"]
""")
    run("docker", "build", "-q", "-t", native, context)
    stack.callback(run, "docker", "rmi", native)
    run(ROOT / "scripts/build-container.sh", role, assets / archive, assets / "SHA256SUMS", previous)
    stack.callback(run, "docker", "rmi", previous)
    candidate = os.getenv(f"PATHCHORD_{role.upper()}_IMAGE", f"pathchord-{role}:local")
    ids = [run("docker", "image", "inspect", "-f", "{{.Id}}", image)
           for image in (native, previous, candidate)]
    check(ids[1] != ids[2], "upgrade must use distinct images")
    print(role, "package, baseline and candidate IDs", *ids, flush=True)
    return ids


def ingress_config(egress, pin, proxy, provider):
    state = "/var/lib/pathchord-ingress"
    transit = resource("TransitProxy", "direct", protocol="direct")
    transit["metadata"]["labels"] = {"route": "direct"}
    return {
        "apiVersion": "pathchord.io/v1", "kind": "List", "metadata": {"name": "migration"},
        "items": [
            resource("IngressService", "local", ingressId="entry", dataDir=state,
                     identity=f"{state}/ingress.key.json", credentialsDir=f"{state}/credentials",
                     controlSocket="/run/pathchord/ingress.sock"),
            resource("Listener", "proxy", type="http", bind=f"{LOOPBACK}:{proxy}", protocols=["tcp"]),
            resource("DNSPolicy", "dns", defaultRoute="local", local={"servers": ["127.0.0.1:53"]}),
            transit, resource("TrafficPolicy", "default", scheduler="effectiveCapacityWeighted"),
            resource("Egress", "exit", host=LOOPBACK, port=egress, publicKey=pin,
                     capabilities={"tcp": True}, transit={"require": {"labels": {"route": "direct"}}},
                     trafficPolicyRef="default"),
            resource("EgressRule", "exit", order=1, match={"targetPorts": [80]}, egressRef="exit"),
            resource("Subscription", "provider",
                     source={"type": "clash", "url": f"https://127.0.0.1:{provider.server_port}/nodes",
                             "credentialsRef": "provider"},
                     refresh={"intervalSeconds": 3600, "timeoutSeconds": 2,
                              "maxAttempts": 1, "backoffSeconds": 1},
                     cache={"path": "provider.snapshot", "maxAgeSeconds": 86400}),
            resource("ProxyRule", "provider", order=2, catchAll=True, select={"labels": {"source.name": "relay"}}),
            resource("FallbackPolicy", "fallback", action="reject"),
        ],
    }


def exercise(stack, directory, assets):
    project = "pc-migrate-" + uuid.uuid4().hex[:10]
    stages = {role: images(stack, assets, directory, project, role) for role in ROLES}
    relay = subscription["serve"](stack)
    provider = subscription["serve"](stack, subscription["certificates"](directory))
    provider.token = uuid.uuid4().hex
    provider.authenticated = threading.Event()
    provider.relay = relay.server_port
    egress, proxy = port(), port()

    def volume(label):
        name = run("docker", "volume", "create", f"{project}-{label}")
        stack.callback(run, "docker", "volume", "rm", name)
        return name

    backup = volume("backup")
    volumes = {}

    def prepare(stage):
        for role in ROLES:
            volumes[role] = (volume(f"{stage}-{role}-config"), volume(f"{stage}-{role}-state"))

    def helper(role, command, data=""):
        config, state = volumes[role]
        args = ["docker", "run", "--rm", "-i", "--network", "none", "-v", f"{config}:/config",
                "-v", f"{state}:/state", "-v", f"{backup}:/backup", "alpine:3.25",
                "sh", "-ec", command]
        return subprocess.run(args, check=True, input=data, capture_output=True,
                              text=True, timeout=30).stdout.strip()

    def snapshot(label):
        for role in ROLES:
            helper(role, f"umask 077; tar cf /backup/{label}-{role}.tar config state")

    def restore(label):
        for role in ROLES:
            helper(role, f"tar xf /backup/{label}-{role}.tar")

    prepare("apk")
    keys = {}
    for role in ROLES:
        state = f"/var/lib/pathchord-{role}"
        # Volume copy-up uses the ownership installed by the APK's package hooks.
        keys[role] = json.loads(run(
            "docker", "run", "--rm", "--network", "none", "-v", f"{volumes[role][1]}:{state}",
            "--entrypoint", "pathchordctl", stages[role][0], "-o", "json", "keygen",
            "--identity-file", f"{state}/{role}.key.json"))["public_key"]
    resources = {
        "ingress": ingress_config(egress, keys["egress"], proxy, provider),
        "egress": resource("EgressService", "exit", egressId="exit", binds=[f"{LOOPBACK}:{egress}"],
                           identity="/var/lib/pathchord-egress/egress.key.json",
                           authorizationDb="/var/lib/pathchord-egress/authorizations.db",
                           controlSocket="/run/pathchord/egress.sock"),
    }
    for role in ROLES:
        helper(role, "cat > /config/service.json", json.dumps(resources[role]))
    helper("ingress", "umask 077; cat > /state/credentials/provider; "
           "chown $(stat -c %u:%g /state) /state/credentials/provider",
           json.dumps({"bearer_token": provider.token}))

    def hashes():
        return [helper(role, f"cd /state && sha256sum {role}.key.json" +
                       (" credentials/provider" if role == "ingress" else "")) for role in ROLES]

    baseline = hashes()

    def cycle(label, index):
        check(hashes() == baseline, "credentials or private identity changed")
        with ExitStack() as running:
            for role in ROLES:
                image = stages[role][index]
                state = "/var/lib/pathchord" + ("-" if index == 0 else "/") + role
                config, data = volumes[role]
                uid = run("docker", "run", "--rm", "--network", "none", "--entrypoint", "id",
                          image, "-u")
                cid = run("docker", "run", "-d", "--network", "host", "--read-only",
                          "--cap-drop", "ALL", "--tmpfs", f"/run/pathchord:uid={uid},mode=0700",
                          "-v", f"{config}:/etc/pathchord/{role}:ro", "-v", f"{data}:{state}",
                          "-v", f"{directory}/ca.pem:/ca.pem:ro", "-e", "SSL_CERT_FILE=/ca.pem", image)
                running.callback(run, "docker", "rm", "-f", cid)
                ctl = ("docker", "exec", cid, "pathchordctl", "--role", role)
                try:
                    run("docker", "exec", cid, "sh", "-ec",
                        f'for i in $(seq 100); do test -S /run/pathchord/{role}.sock && exit 0; '
                        'sleep 0.1; done; exit 1')
                    run(*ctl, "is-ready")
                except subprocess.CalledProcessError:
                    print(run("docker", "logs", cid))
                    raise
                if role == "egress":
                    exit_ctl = ctl
                    if index == 0 and label == "package":
                        run(*ctl, "enroll", "add", "--ingress-id", "entry", "--public-key", keys["ingress"])
                    records = json.loads(run(*ctl, "-o", "json", "get", "enrollments"))["result"]["items"]
                    check([r["state"] for r in records] == ["enabled"], "expected one retained grant")
                    exit_id = cid
            run(*ctl, "wait", "--for=connected", "--timeout=15s")
            status = json.loads(run(*exit_ctl, "-o", "json", "status"))["result"]
            check(status["runtime"]["active_sessions"] == 1, "new Session not established")
            subscription["verify_relay"](proxy, relay.server_port)
            if label == "upgrade":
                # Deliberately diverge after the backup. Rollback must discard this mutation.
                run(*exit_ctl, "enroll", "revoke", "--ingress-id", "entry", "--yes")
            for container in (cid, exit_id):
                run("docker", "stop", container)
                check(run("docker", "wait", container) == "0", "unclean shutdown")
        print(label, "identity, grant, fresh Session and subscription relay OK", flush=True)

    cycle("package", 0)
    check(provider.authenticated.is_set(), "HTTPS subscription failed")
    provider.shutdown()
    provider.server_close()
    snapshot("native")
    prepare("docker")
    restore("native")
    for role in ROLES:
        helper(role, f"sed -i 's|/var/lib/pathchord-{role}|/var/lib/pathchord/{role}|g' "
               "/config/service.json; chown -R 10001:10001 /state")
    cycle("migration", 1)
    snapshot("previous")
    cycle("upgrade", 2)
    prepare("rollback")
    restore("previous")
    cycle("rollback", 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        exercise(stack, Path(tmp), parser.parse_args().assets.resolve())
