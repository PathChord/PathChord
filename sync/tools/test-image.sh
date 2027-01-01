#!/usr/bin/env bash
# Run from sync/ against the selected native image and the packaged migrations.
set -euo pipefail
image=${1:?supply a local image}
arch=$(uname -m)
case "$arch" in
  x86_64) platform=amd64 ;;
  aarch64|arm64) platform=arm64 ;;
  *) exit 1 ;;
esac
[[ $(docker image inspect --format '{{.Architecture}}' "$image") == "$platform" ]]
name=sync-test-$(cat /proc/sys/kernel/random/uuid)
state=$name-state
backup=$name-backup
restore=$name-restore
stop_services() {
  docker rm -fv "$name-https" "$name" >/dev/null 2>&1 || true
}
cleanup() {
  stop_services
  docker volume rm "$state" "$backup" "$restore" >/dev/null
}
trap cleanup EXIT
for volume in "$state" "$backup" "$restore"; do docker volume create "$volume" >/dev/null; done
flags=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges)
# Use the packaged historical schema and retain a recognizable row across init.
cat dist/migrations/000{1,2,3}.sql | docker run --rm -i "${flags[@]}" -v "$state:/data" --entrypoint node "$image" -e '
  const db = new (require("node:sqlite").DatabaseSync)(process.env.SYNC_DB);
  db.exec(require("node:fs").readFileSync(0,"utf8"));
  const namespaceId=crypto.randomUUID(), epoch=crypto.randomUUID();
  db.prepare("INSERT INTO namespaces(id,epoch,name,head,quota) VALUES(?,?,?,?,?)").run(namespaceId,epoch,"legacy",JSON.stringify({namespaceId,epoch,revision:0,digest:null,checkpoint:null,frozen:false}),1048576);
  db.close();'
docker run --rm "${flags[@]}" -v "$state:/data" "$image" init
export SYNC_ROOT_TOKEN
auth_seed=$(docker run --rm "${flags[@]}" --entrypoint node "$image" -p 'require("node:crypto").randomBytes(32).toString("base64url")')
SYNC_ROOT_TOKEN=$auth_seed
start_services() {
  docker run -d "${flags[@]}" --name "$name" -v "$1:/data" -e SYNC_ROOT_TOKEN "$image" >/dev/null
  docker run -d --network "container:$name" --name "$name-https" caddy:2-alpine \
    caddy reverse-proxy --from https://localhost --to 127.0.0.1:8787 --internal-certs >/dev/null
  for ((i=0;i<40;i++)); do
    if docker exec "$name-https" cat /data/caddy/pki/authorities/local/root.crt 2>/dev/null | docker exec -i "$name" node -e '
      const ca=require("node:fs").readFileSync(0);
      require("node:https").get("https://localhost/api/v1/health",{ca,family:4},res=>process.exit(res.statusCode===200?0:1)).on("error",()=>process.exit(1))'; then return; fi
    sleep 1
  done
  docker logs "$name"; docker logs "$name-https"; exit 1
}
check_api() {
  docker exec "$name-https" cat /data/caddy/pki/authorities/local/root.crt | docker exec -i "$name" node -e '
    const assert=require("node:assert/strict"), ca=require("node:fs").readFileSync(0);
    assert.equal(process.getuid(),1000);
    const add=process.argv[1]==="create";
    const headers={Authorization:"Bearer "+process.env.SYNC_ROOT_TOKEN,"Idempotency-Key":crypto.randomUUID(),"Content-Type":"application/json"};
    const req=require("node:https").request("https://localhost/api/v1/namespaces",{ca,family:4,headers,method:add?"POST":"GET"},res=>{
      assert.equal(res.statusCode,add?201:200);
      let data=""; res.on("data",part=>data+=part);
      res.on("end",()=>{
        const body=JSON.parse(data);
        if(add) console.log(body.namespace.namespaceId);
        else {
          assert.equal(body.namespaces.length,2);
          assert(body.namespaces.some(n=>n.name==="legacy"));
          assert(body.namespaces.some(n=>n.name==="persistent"&&n.namespaceId===process.argv[1]));
        }
      });
    });
    req.end(add?JSON.stringify({name:"persistent"}):undefined);' "$1"
}
start_services "$state"
id=$(check_api create)
stop_services
# Take a cold backup. Restore to a distinct empty volume after restart.
docker run --rm "${flags[@]}" -v "$state:/source:ro" -v "$backup:/data" --entrypoint cp "$image" /source/sync.sqlite /data/sync.sqlite
start_services "$state"
check_api "$id"
stop_services
docker run --rm "${flags[@]}" -v "$restore:/data" -v "$backup:/backup:ro" --entrypoint cp "$image" /backup/sync.sqlite /data/sync.sqlite
start_services "$restore"
check_api "$id"
echo "Native $platform HTTPS, upgrade, restart and cold restore passed"
