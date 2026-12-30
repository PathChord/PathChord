// Compare Ubuntu packages within the distribution to account for backports.
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

export function pendingUpdates(listing) {
  return listing.split("\n").flatMap((line) => {
    const match =
      /^Inst (openssh-client|libssl[\w.-]*|libcrypto[\w.-]*|openssl)(?::\S+)? \[([^\]]+)\] \((\S+)/.exec(
        line,
      );
    if (!match) return [];
    const [, name, current, available] = match;
    return [
      `${name} ${current} -> ${available}. Review the distribution changelog and update the signing host.`,
    ];
  });
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const run = (cmd, args) =>
    execFileSync(cmd, args, {
      encoding: "utf8",
      env: { ...process.env, LC_ALL: "C" },
    });
  console.log(run("dpkg-query", ["-W", "openssh-client", "openssl"]));
  const updates = pendingUpdates(
    run("apt-get", [
      "-s",
      "--only-upgrade",
      "install",
      "openssh-client",
      "openssl",
      ...run("dpkg-query", [
        "-W",
        "-f=${binary:Package} ${db:Status-Status}\\n",
        "libssl*",
      ])
        .split("\n")
        .filter((l) => l.endsWith(" installed"))
        .map((l) => l.split(" ")[0]),
    ]),
  );
  for (const update of updates) console.error("::error::" + update);
  if (updates.length) process.exitCode = 1;
}
