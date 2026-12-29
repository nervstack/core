#!/bin/sh
# Use a fresh container per startup check. No host data, external network or published port.
set -eu
image=$1
id=
cleanup() {
    if [ -n "$id" ]; then docker rm -f "$id" >/dev/null; fi
}
trap cleanup EXIT
for startup in missing invalid; do
    set --
    if [ "$startup" = invalid ]; then set -- -e NERVSTACK_API_TOKEN=invalid; fi
    id=$(docker run -d --network none --cap-drop ALL "$@" "$image")
    test "$(timeout 60 docker wait "$id")" = 1
    docker logs "$id" 2>&1 | grep -q 'Check NERVSTACK_API_TOKEN'
    cleanup
    id=
done

NERVSTACK_API_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
export NERVSTACK_API_TOKEN
id=$(docker run -d --network none --cap-drop ALL -e NERVSTACK_API_TOKEN "$image")
unset NERVSTACK_API_TOKEN
test "$(docker exec "$id" id -u)" != 0
docker exec -i "$id" python - < tools/smoke_api.py
docker exec "$id" python -c '
import os, pathlib
assert not any(os.getenv(k) for k in ("AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY","AWS_SESSION_TOKEN"))
assert not pathlib.Path.home().joinpath(".aws").exists()
def listeners(path):
    return [line.split()[1] for line in path.read_text().splitlines()[1:] if line.split()[3] == "0A"]
assert listeners(pathlib.Path("/proc/net/tcp")) == ["0100007F:1F40"]
ipv6 = pathlib.Path("/proc/net/tcp6")
assert not ipv6.exists() or not listeners(ipv6)
from nervstack.config import application_dir
root = application_dir()
assert (root.with_name("nervstack-bundles") / "patches.json").read_text() == "[]"
assert root.stat().st_mode & 0o077 == 0'
docker exec "$id" nervstack scan --demo
docker exec "$id" nervstack report --json
docker stop --timeout 30 "$id" >/dev/null
case "$(docker wait "$id")" in 0|143) ;; *) exit 1 ;; esac
docker logs "$id" 2>&1 | grep -q 'Application shutdown complete'
