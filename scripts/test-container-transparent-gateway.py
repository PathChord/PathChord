#!/usr/bin/env python3
"""Run inside an offline disposable Linux VM booted with pathchord.disposable=1.

Pass --archive a docker-save tar containing pathchord-ingress:local. The VM
needs Docker Engine and Compose, iproute2, nft, Python 3 and nsenter. A fresh
daemon runs inside the existing Linux smoke fixture's gateway namespace.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import shutil

HERE = Path(__file__).resolve().parent
COMPOSE = HERE.parent / "packaging/docker/transparent"
spec = importlib.util.spec_from_file_location("linux_platforms", HERE / "test-linux-platforms.py")
linux = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linux)
run = linux.run


class Gateway(linux.Harness):
    compose = None

    def setup(self):
        super().setup()
        # Host networking belongs to this fixture's proxy namespace exclusively.
        endpoint = f"unix://{self.output}/docker.sock"
        os.environ["DOCKER_HOST"] = endpoint
        os.environ.pop("DOCKER_CONTEXT", None)
        with (self.output / "dockerd.log").open("w") as log:
            daemon = linux.spawn(
                "dockerd", "--host", endpoint,
                "--data-root", self.output / "images", "--exec-root", self.output / "run",
                "--pidfile", self.output / "docker.pid", "--storage-driver=vfs",
                "--bridge=none", "--iptables=false", "--ip6tables=false",
                ns=self.proxy_ns, stdout=log, stderr=log,
            )
        self.children.append(daemon)
        self.wait(lambda: run("docker", "info", check=False).returncode == 0, daemon)
        run("docker", "load", "-i", self.options.archive, timeout=90)

    def configure(self, mode, family, label):
        self.mode = mode
        return super().configure(mode, family, label)

    def start(self, work, env=None, failure=False):
        # Retain the native smoke suite's generated dual-stack addresses and
        # journal checks. Mount only its resource file and data directory.
        config = work / "config.yaml"
        resources = config.read_text().split("\n---\n")
        service = json.loads(resources[-1])
        state = "/var/lib/pathchord/ingress"
        service["spec"].update(dataDir=state, credentialsDir=state + "/credentials")
        resources[-1] = json.dumps(service)
        config.write_text("\n---\n".join(resources))
        data = work / "data"
        data.mkdir(mode=0o700, exist_ok=True)
        if self.mode == "redirect":
            os.chown(data, 10001, 10001)

        template = COMPOSE / f"compose.{self.mode}.yaml"
        project = json.loads(run("docker", "compose", "-f", template, "config", "--format", "json").stdout)
        ingress = project["services"]["ingress"]
        ingress["volumes"] = [f"{config}:/etc/pathchord/ingress/config.yaml:ro", f"{data}:{state}"]
        if env:
            # The rollback test injects a failing second-family route mutation.
            shim = work / "tools/ip"
            shim.write_text(shim.read_text().replace(f"exec {shutil.which('ip')}", "exec /sbin/ip"))
            ingress["volumes"].append(f"{shim}:/test/ip:ro")
            ingress["environment"] = {"PATH": "/test:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        project.pop("volumes", None)
        manifest = work / "compose.json"
        manifest.write_text(json.dumps(project))
        self.compose = ["docker", "compose", "-p", "pc-gateway", "-f", manifest]
        run(*self.compose, "up", "-d", "--pull", "never", "--force-recreate")
        container = run(*self.compose, "ps", "-aq", "ingress").stdout.strip()

        def ready():
            status = json.loads(run("docker", "inspect", container).stdout)[0]["State"]
            if not status["Running"]:
                if failure and status["ExitCode"] != 0:
                    return True
                raise RuntimeError(run(*self.compose, "logs").stdout)
            return not failure and run("docker", "exec", container, "pathchordctl", "status",
                                       check=False).returncode == 0

        self.wait(ready, timeout=15)
        if failure:
            self.stop(check=False)

    def stop(self, crash=False, check=True):
        if not self.compose:
            return
        before = self.filters()
        run(*self.compose, "kill" if crash else "stop", check=check)
        if check and not crash:
            container = run(*self.compose, "ps", "-aq", "ingress").stdout.strip()
            assert run("docker", "inspect", "-f", "{{.State.ExitCode}}", container).stdout.strip() == "0"
        run(*self.compose, "down", "-v", check=check)
        self.compose = None
        if check:
            assert before == self.filters(), "administrator packet rules changed"

    def filters(self):
        return run("nft", "-s", "list", "ruleset", ns=self.proxy_ns).stdout


if __name__ == "__main__":
    if "pathchord.disposable=1" not in Path("/proc/cmdline").read_text().split() or os.geteuid():
        sys.exit("requires root in a disposable guest booted with pathchord.disposable=1")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True)
    parser.set_defaults(ingress="pathchord-ingressd", output=None, modes=("redirect", "tproxy"),
                        skip_ebpf=True, revision=os.environ.get("PATHCHORD_INGRESS_IMAGE", "pathchord-ingress:local"))
    Gateway(parser.parse_args()).execute()
