alias build := youki-release
alias youki := youki-dev

KIND_CLUSTER_NAME := 'youki'
KIND_SYSTEMD_CLUSTER_NAME := 'youki-systemd'
KIND_DEPLOY_CLUSTER_NAME := 'youki-deploy'
KIND_CRIO_CLUSTER_NAME := 'youki-deploy-crio'
YOUKI_INSTALLER_IMAGE := 'youki-installer:latest'
# CRI-O looks up a short image name in its search registries, so use the full
# localhost/ name for the copy in the local storage of the nodes.
YOUKI_INSTALLER_IMAGE_CRIO := 'localhost/youki-installer:latest'

cwd := justfile_directory()

# build

# build all binaries
build-all: youki-release contest

# build youki in dev mode
youki-dev:
    {{ cwd }}/scripts/build.sh -o {{ cwd }} -c youki

# build youki in release mode
youki-release:
    {{ cwd }}/scripts/build.sh -o {{ cwd }} -r -c youki

# build runtimetest binary
runtimetest:
    {{ cwd }}/scripts/build.sh -o {{ cwd }} -r -c runtimetest

# build contest
contest:
    {{ cwd }}/scripts/build.sh -o {{ cwd }} -r -c contest

# install youki to /usr/local/sbin
install:
    install -D -m 0755 {{ cwd }}/youki "${PREFIX-/usr/local/sbin}/youki"

# Tests

# run integration tests
test-integration: test-oci test-contest

# run all tests except rust-oci 
test-all: test-basic test-features test-oci containerd-test # currently not doing rust-oci here

# run basic tests
test-basic: test-unit test-doc

# run cargo unit tests
test-unit:
    {{ cwd }}/scripts/cargo.sh test --lib --bins --all --all-targets --all-features --no-fail-fast -- --test-threads=1

# run cargo doc tests
test-doc:
    {{ cwd }}/scripts/cargo.sh test --doc -- --test-threads=1

# run permutated feature compilation tests
test-features:
    {{ cwd }}/scripts/features_test.sh

# run oci integration tests through runtime-tools
test-oci:
    {{ cwd }}/scripts/oci_integration_tests.sh {{ cwd }}

# run rust oci integration tests
test-contest *TESTNAME: youki-release contest
    sudo {{ cwd }}/scripts/contest.sh {{ cwd }}/youki {{TESTNAME}}

# run rust oci integration tests in rootless mode, as the current user
test-contest-rootless *TESTNAME: youki-release contest
    ROOTLESS=1 {{ cwd }}/scripts/contest.sh {{ cwd }}/youki {{TESTNAME}}

# Run the Wasm contest group with one engine (wasmer, wasmedge or wasmtime)
test-wasm ENGINE:
    {{ cwd }}/scripts/wasm_test.sh {{ ENGINE }}

# validate rust oci integration tests on runc
validate-contest-runc *TESTNAME: contest
    sudo RUNTIME_KIND="runc" {{ cwd }}/scripts/contest.sh runc {{TESTNAME}}

# test podman rootless works with youki
test-rootless-podman:
    {{ cwd }}/tests/rootless-tests/run.sh {{ cwd }}/youki

# test docker-in-docker works with youki
test-dind:
    {{ cwd }}/tests/dind/run.sh

# test runc compatibility
test-runc-comp *RUNTIME_BINARY:
    {{ cwd }}/tests/runc/runc_integration_test.sh {{RUNTIME_BINARY}}

# regenerate the runc test pattern from the runc submodule's bats files
update-runc-test-pattern:
    {{ cwd }}/tests/runc/update_runc_test_pattern.sh

# run containerd integration tests
containerd-test: youki-dev
    vagrant up containerd2youki
    vagrant provision containerd2youki --provision-with test

# run containerd integration tests
clean-containerd-test:
    vagrant destroy containerd2youki

[private]
kind-cluster: bin-kind
    #!/usr/bin/env bash
    set -euo pipefail

    mkdir -p tests/k8s/_out/
    docker buildx build -f tests/k8s/Dockerfile --target kind-node --iidfile=tests/k8s/_out/img --load .
    image=$(cat tests/k8s/_out/img)
    bin/kind create cluster --name {{ KIND_CLUSTER_NAME }} --image=$image

# run youki with kind
test-kind: kind-cluster
    #!/usr/bin/env bash
    set -euo pipefail
    context=kind-{{ KIND_CLUSTER_NAME }}
    dump_diagnostics() {
        echo "::group::nginx-deployment diagnostics"
        kubectl --context="$context" describe deployment nginx-deployment || true
        kubectl --context="$context" describe pods --selector app=nginx || true
        kubectl --context="$context" get events --sort-by=.lastTimestamp || true
        kubectl --context="$context" logs --selector app=nginx --all-containers --prefix --tail=-1 || true
        echo "::endgroup::"
    }
    trap dump_diagnostics ERR
    kubectl --context="$context" apply -f tests/k8s/runtimeclass.yaml -f tests/k8s/deploy.yaml
    kubectl --context="$context" wait deployment nginx-deployment --for condition=Available=True --timeout=90s
    kubectl --context="$context" get pods -o wide
    kubectl --context="$context" delete -f tests/k8s/runtimeclass.yaml -f tests/k8s/deploy.yaml

[private]
kind-cluster-systemd-cgroup: bin-kind
    #!/usr/bin/env bash
    set -euo pipefail

    mkdir -p tests/k8s/_out/
    docker buildx build -f tests/k8s/Dockerfile --target kind-node-systemd-cgroup --iidfile=tests/k8s/_out/img-systemd --load .
    image=$(cat tests/k8s/_out/img-systemd)
    bin/kind create cluster --name {{ KIND_SYSTEMD_CLUSTER_NAME }} --image=$image

# run youki with kind and systemd cgroup enabled (regression test for dbus socket path)
test-kind-systemd-cgroup: kind-cluster-systemd-cgroup
    #!/usr/bin/env bash
    set -euo pipefail
    context=kind-{{ KIND_SYSTEMD_CLUSTER_NAME }}
    dump_diagnostics() {
        echo "::group::nginx-deployment diagnostics"
        kubectl --context="$context" describe deployment nginx-deployment || true
        kubectl --context="$context" describe pods --selector app=nginx || true
        kubectl --context="$context" get events --sort-by=.lastTimestamp || true
        kubectl --context="$context" logs --selector app=nginx --all-containers --prefix --tail=-1 || true
        echo "::endgroup::"
    }
    trap dump_diagnostics ERR
    kubectl --context="$context" apply -f tests/k8s/runtimeclass.yaml -f tests/k8s/deploy.yaml
    kubectl --context="$context" wait deployment nginx-deployment --for condition=Available=True --timeout=90s
    kubectl --context="$context" get pods -o wide
    kubectl --context="$context" delete -f tests/k8s/runtimeclass.yaml -f tests/k8s/deploy.yaml

# Bin

[private]
bin-kind:
	docker buildx build --output=bin/ -f tests/k8s/Dockerfile --target kind-bin .

# Clean

# Clean kind test env
clean-test-kind:
	kind delete cluster --name {{ KIND_CLUSTER_NAME }}

# Clean kind test env (systemd cgroup variant)
clean-test-kind-systemd-cgroup:
	kind delete cluster --name {{ KIND_SYSTEMD_CLUSTER_NAME }}

[private]
kind-cluster-multi:
    #!/usr/bin/env bash
    set -euo pipefail

    if kind get clusters 2>/dev/null | grep -qx "{{ KIND_DEPLOY_CLUSTER_NAME }}"; then
        echo "kind cluster '{{ KIND_DEPLOY_CLUSTER_NAME }}' already exists, skipping creation"
        exit 0
    fi

    kind create cluster \
        --name {{ KIND_DEPLOY_CLUSTER_NAME }} \
        --config tools/youki-deploy/kind-config.yaml

[private]
youki-installer-image:
    docker buildx build \
        -f tools/youki-deploy/Dockerfile \
        -t {{ YOUKI_INSTALLER_IMAGE }} \
        --load .

# install youki on every node of a multi-node kind cluster
kind-deploy: kind-cluster-multi youki-installer-image
    kind load docker-image {{ YOUKI_INSTALLER_IMAGE }} --name {{ KIND_DEPLOY_CLUSTER_NAME }}
    kubectl --context=kind-{{ KIND_DEPLOY_CLUSTER_NAME }} apply -f tools/youki-deploy/youki-deploy.yaml
    kubectl --context=kind-{{ KIND_DEPLOY_CLUSTER_NAME }} -n youki-system rollout status ds/youki-deploy --timeout=180s

# test youki on the deployed multi-node kind cluster
test-kind-deploy: kind-deploy
    kubectl --context=kind-{{ KIND_DEPLOY_CLUSTER_NAME }} apply -f tests/k8s/deploy.yaml
    kubectl --context=kind-{{ KIND_DEPLOY_CLUSTER_NAME }} wait deployment nginx-deployment --for condition=Available=True --timeout=120s
    kubectl --context=kind-{{ KIND_DEPLOY_CLUSTER_NAME }} get pods -o wide
    kubectl --context=kind-{{ KIND_DEPLOY_CLUSTER_NAME }} delete -f tests/k8s/deploy.yaml

# Clean kind cluster
clean-test-kind-deploy:
	kind delete cluster --name {{ KIND_DEPLOY_CLUSTER_NAME }}

[private]
kind-cluster-crio:
    #!/usr/bin/env bash
    set -euo pipefail

    if kind get clusters 2>/dev/null | grep -qx "{{ KIND_CRIO_CLUSTER_NAME }}"; then
        # kind also lists a cluster whose containers are stopped, and
        # `docker exec` then fails. Start the nodes and wait for the API.
        stopped=$(docker ps -a \
            --filter "label=io.x-k8s.kind.cluster={{ KIND_CRIO_CLUSTER_NAME }}" \
            --filter "status=created" --filter "status=exited" \
            --filter "status=paused" --filter "status=dead" -q)
        if [ -n "${stopped}" ]; then
            echo "cluster '{{ KIND_CRIO_CLUSTER_NAME }}' is stopped, starting the nodes"
            docker start ${stopped} >/dev/null
            for _ in $(seq 60); do
                if kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} \
                    get nodes >/dev/null 2>&1; then
                    break
                fi
                sleep 5
            done
            if ! kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} \
                get nodes >/dev/null 2>&1; then
                echo "cluster '{{ KIND_CRIO_CLUSTER_NAME }}' did not start." \
                     "Run 'just clean-test-kind-deploy-crio' and try again." >&2
                exit 1
            fi
        fi
        echo "kind cluster '{{ KIND_CRIO_CLUSTER_NAME }}' already exists, skipping creation"
        exit 0
    fi

    mkdir -p tests/k8s/_out/
    docker buildx build \
        -f tests/k8s/Dockerfile \
        --target kind-node-crio \
        --iidfile=tests/k8s/_out/img-crio \
        --load .

    kind create cluster \
        --name {{ KIND_CRIO_CLUSTER_NAME }} \
        --image "$(cat tests/k8s/_out/img-crio)" \
        --config tools/youki-deploy/kind-config-crio.yaml

# install youki on every node of a CRI-O kind cluster
kind-deploy-crio: kind-cluster-crio youki-installer-image
    #!/usr/bin/env bash
    set -euo pipefail

    # `kind load docker-image` writes to containerd, which these nodes do not
    # run. Use skopeo to copy the image into the storage of each node.
    # Do not stage the file in /tmp: systemd mounts a tmpfs over it in the
    # node, which hides the file that `docker cp` writes.
    mkdir -p tests/k8s/_out/
    docker save {{ YOUKI_INSTALLER_IMAGE }} -o tests/k8s/_out/youki-installer.tar
    for node in $(kind get nodes --name {{ KIND_CRIO_CLUSTER_NAME }}); do
        echo "loading {{ YOUKI_INSTALLER_IMAGE_CRIO }} into ${node}"
        docker cp tests/k8s/_out/youki-installer.tar "${node}":/var/tmp/youki-installer.tar
        docker exec "${node}" skopeo copy \
            docker-archive:/var/tmp/youki-installer.tar \
            containers-storage:{{ YOUKI_INSTALLER_IMAGE_CRIO }}
        docker exec "${node}" rm -f /var/tmp/youki-installer.tar
    done

    sed 's#image: {{ YOUKI_INSTALLER_IMAGE }}#image: {{ YOUKI_INSTALLER_IMAGE_CRIO }}#' \
        tools/youki-deploy/youki-deploy-crio.yaml \
        | kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} apply -f -
    kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} -n youki-system \
        rollout status ds/youki-deploy-crio --timeout=180s

# test youki on the deployed CRI-O kind cluster
test-kind-deploy-crio: kind-deploy-crio
    kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} apply -f tests/k8s/deploy.yaml
    kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} wait deployment nginx-deployment --for condition=Available=True --timeout=120s
    kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} get pods -o wide
    kubectl --context=kind-{{ KIND_CRIO_CLUSTER_NAME }} delete -f tests/k8s/deploy.yaml

# Clean CRI-O kind cluster
clean-test-kind-deploy-crio:
	kind delete cluster --name {{ KIND_CRIO_CLUSTER_NAME }}

# misc

# run bpftrace hack
hack-bpftrace:
    BPFTRACE_STRLEN=120 ./hack/debug.bt

# a hacky benchmark method we have been using casually to compare performance
hack-benchmark:
    #!/usr/bin/env bash
    set -euo pipefail

    hyperfine \
        --prepare 'sudo sync; echo 3 | sudo tee /proc/sys/vm/drop_caches' \
        --warmup 10 \
        --min-runs 100 \
        'sudo {{ cwd }}/youki create -b tutorial a && sudo {{ cwd }}/youki start a && sudo {{ cwd }}/youki delete -f a'

# run linting on project
lint:
    {{ cwd }}/scripts/cargo.sh fmt --all -- --check
    {{ cwd }}/scripts/cargo.sh clippy --all --all-targets --all-features -- -D warnings

# run spellcheck
spellcheck:
    typos

# run format on project
format:
    {{ cwd }}/scripts/cargo.sh fmt --all

# cleans up generated artifacts
clean:
    {{ cwd }}/scripts/clean.sh {{ cwd }}

# install tools used in dev
dev-prepare:
    {{ cwd }}/scripts/cargo.sh install typos-cli

# setup dependencies in CI
ci-prepare:
    #!/usr/bin/env bash
    set -euo pipefail

    # Check if system is Ubuntu
    if [[ -f /etc/lsb-release ]]; then
        source /etc/lsb-release
        if [[ $DISTRIB_ID == "Ubuntu" ]]; then
            echo "System is Ubuntu"
            apt-get -y update
            apt-get install -y \
                pkg-config \
                libsystemd-dev \
                build-essential \
                libelf-dev \
                libseccomp-dev \
                libclang-dev \
                libssl-dev
            exit 0
        fi
    fi

    echo "Unknown system. The CI is only configured for Ubuntu. You will need to forge your own path. Good luck!"
    exit 1

ci-musl-prepare: ci-prepare
    #!/usr/bin/env bash
    set -euo pipefail

    # Check if system is Ubuntu
    if [[ -f /etc/lsb-release ]]; then
        source /etc/lsb-release
        if [[ $DISTRIB_ID == "Ubuntu" ]]; then
            echo "System is Ubuntu"
            apt-get -y update
            apt-get install -y \
                musl-dev \
                musl-tools
            exit 0
        fi
    fi

    echo "Unknown system. The CI is only configured for Ubuntu. You will need to forge your own path. Good luck!"
    exit 1

version-up version:
    #!/usr/bin/bash
    set -ex
    git grep -l "^version = .* # MARK: Version" | xargs sed -i 's/version = "[0-9]\.[0-9]\.[0-9]" # MARK: Version/version = "{{version}}" # MARK: Version/g'
    git grep -l "} # MARK: Version" | grep -v justfile | xargs sed -i 's/version = "[0-9]\.[0-9]\.[0-9]"\([^}]*\)} # MARK: Version/version = "{{version}}"\1} # MARK: Version/g'
    {{ cwd }}/scripts/release_tag.sh {{version}}
    NEXT_VERSION=$(echo {{version}} | awk -F. -v OFS=. '{$NF += 1 ; print}')
    sed -i "s/{{version}}/$NEXT_VERSION/g" .tagpr
    # Need to update the lockfile.
    cargo update --workspace

contest-list: contest
   {{ cwd }}/contest list
