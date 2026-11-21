# you may have to change those settings:
export VMSHED_TEST_TIMEOUT=30m
export DRBD_TESTS_SUB_DIR=tests

# may be windrbd-1.1-from-gitlab or windrbd-1.2-from-gitlab
if [ ! "$WINDRBD_VERSION" ] ; then WINDRBD_VERSION=windrbd-1.2-from-gitlab ; fi
export WINDRBD_VERSION
echo "WinDRBD version is $WINDRBD_VERSION ..."

export LINBIT_DOCKER_REGISTRY=registry.at.linbit.com
export DRBD_TEST_DOCKER_IMAGE=$LINBIT_DOCKER_REGISTRY/drbd9-tests
# accept all 9.X DRBD versions - we have a separate WINDRBD_VERSION
# which we also check and use for provisioning.
export DRBD_VERSION=9.*
export DRBD_UTILS_VERSION=9.0.0.latest-*
# export SKIP_PULL=true
export PULL_WINDOWS_ONLY=true
# export LINBIT_CI_MAX_CPUS=3
# export LINBIT_CI_MAX_CPUS=6
# strange behaviour:
# export LINBIT_CI_MAX_CPUS=20
# lets see if this works:
# no:
# export LINBIT_CI_MAX_CPUS=10
# This is required for the connect-5 test: else we get failures
export LINBIT_CI_MAX_CPUS=5

# fails: (which is intended)
# export VIRTER_TIME_SSH_PING_COUNT=1
# This should be enough:
export VIRTER_TIME_SSH_PING_COUNT=600

# should fail: yes it does!
# export VIRTER_TIME_SHUTDOWN_TIMEOUT=1
export VIRTER_TIME_SHUTDOWN_TIMEOUT=300s

# time ./virter/run-test.sh --variant=windows
time ./virter/run-test.sh --variant=windows --repeats=3
# time ./virter/run-test.sh --variant=windows --repeats=3 --base-image=windows-2016-no-defender
# time ./virter/run-test.sh --variant=windows --torun=concurrent-disconnect --repeats=5
# time ./virter/run-test.sh --variant=windows --torun=resync-to-older,resync-multiple-interrupt,diskless  --repeats=3
# time ./virter/run-test.sh --variant=windows --torun=quorum-tiebreaker --repeats=10
# time ./virter/run-test.sh --variant=windows --torun=quorum-check-quorumless,quorum-degraded-join,outdate-not-all,quorum,quorum-multi-volume,quorum-tiebreaker,resync-reconciliation,resync-from-weak,outdate-early --repeats=3
# time ./virter/run-test.sh --variant=windows --torun=quorum-check-quorumless,quorum-degraded-join,outdate-not-all,quorum,quorum-multi-volume,quorum-tiebreaker,resync-reconciliation,resync-from-weak,outdate-early --repeats=3
# time ./virter/run-test.sh --variant=windows --repeats=10
# time ./virter/run-test.sh --variant=windows --torun=diskless --repeats=3
# time ./virter/run-test.sh --variant=windows --torun=diskless --repeats=100
# time ./virter/run-test.sh --variant=windows --torun=diskless --repeats=10
# time ./virter/run-test.sh --variant=windows --torun=invalid-names

# time ./virter/run-test.sh --base-image=windows-server-2019-created-2023 --startvm=250 --torun=add-connect-delete,add-path-multiple-times,connect,diskless,double-promote-diskless,invalid-names,outdate,quorum,quorum-failover-reconnect,rename,resync-after,resync-after-failover-to-dless,resync-initial,split-brain,stress-connect-and-2pc,suspend-io
# time ./virter/run-test.sh --base-image=windows-server-2019-created-2023 --startvm=250 --torun=add-connect-delete,add-path-multiple-times,connect,diskless,double-promote-diskless,invalid-names,outdate,quorum,quorum-failover-reconnect,rename,resync-after,resync-after-failover-to-dless,resync-initial,split-brain,stress-connect-and-2pc,suspend-io --repeats=3
# all tests 3 times.
# time ./virter/run-test.sh --base-image=windows-server-2019-created-2023 --startvm=250 --repeats=3
ret=$?

export PROJECT=windrbd
export DRBD_TEST_SERIES="stability"
export DRBD9_TESTS_VERSION=$(git rev-parse HEAD)
export DRBD9_TESTS_REF=$(git rev-parse --abbrev-ref HEAD)
if [ ! "$WINDRBD_REF" ] ; then WINDRBD_REF=$(git -C .. describe --tags) ; fi
export WINDRBD_REF

echo "About to insert results.json in elastic search ... ($WINDRBD_VERSION, $WINDRBD_REF)"

./virter/elasticsearch/elasticsearch-insert.sh https://es01.at.linbit.com tests-out/results.json

echo "Done, returning status $ret"

exit $ret
