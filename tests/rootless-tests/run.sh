# This is a temporary test-collection for validating youki runs correctly with podman in rootless mode
# This will be moved to a proper rust based test crate, similar to rust-integration tests soon

set -ex

runtime=$1

# log the podman version and cgroup manager
podman --version
podman info --format '{{.Host.CgroupManager}}'

podman rm --force --ignore create-test # remove if existing

podman create --runtime $runtime --name create-test hello-world
log=$(podman start -a create-test)
echo $log | grep "This message shows that your installation appears to be working correctly"
podman rm --force --ignore create-test

rand=$(head -c 10 /dev/random | base64)

log=$(podman run --runtime $runtime fedora echo "$rand")
echo $log | grep $rand

podman kill exec-test || true # ignore failure for killing
podman rm --force --ignore exec-test
podman run -d --runtime $runtime --name exec-test busybox sleep 10m

rand=$(head -c 10 /dev/random | base64)

log=$(podman exec --runtime $runtime exec-test echo "$rand")
echo $log | grep $rand

CGROUP_SUB_PATH=$(podman inspect exec-test | jq .[0].State.CgroupPath | tr -d "\"")
CGROUP_PATH="/sys/fs/cgroup$CGROUP_SUB_PATH/cgroup.procs"

# assert we have exactly one process in the cgroup
test $(cat $CGROUP_PATH | wc -l) -eq 1
# assert pid match
test $(cat $CGROUP_PATH) -eq $(podman inspect exec-test | jq .[0].State.Pid)

podman exec -d --runtime $runtime exec-test sleep 5m

# we cannot exactly check the pid of tenant here, instead just check that there are
# two processes in the same cgroup now
test $(cat $CGROUP_PATH | wc -l) -eq 2

podman kill exec-test
podman rm --force --ignore exec-test

# Keep-id maps the invoking user's UID and primary GID into the container,
# so the container should report the same UID, GID, and only the primary group.
test_keep_id() {
    echo "Running keep-id test"

    expected_uid=$(id -u)
    expected_gid=$(id -g)
    expected_groups=$(id -g)

    if ! actual=$(podman run --rm --runtime "$runtime" --userns=keep-id busybox sh -c 'echo "$(id -u) $(id -g) $(id -G)"'); then
        echo "keep-id test failed: podman run failed" >&2
        return 1
    fi

    read -r actual_uid actual_gid actual_groups <<EOF
$actual
EOF

    if [ "$actual_uid" != "$expected_uid" ] ||
        [ "$actual_gid" != "$expected_gid" ] ||
        [ "$actual_groups" != "$expected_groups" ]; then
        echo "keep-id test failed" >&2
        echo "  uid: expected=$expected_uid actual=$actual_uid" >&2
        echo "  gid: expected=$expected_gid actual=$actual_gid" >&2
        echo "  groups: expected=$expected_groups actual=$actual_groups" >&2
        return 1
    fi

    echo "keep-id test passed"
}

test_keep_id
