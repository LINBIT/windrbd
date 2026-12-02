# you may have to change those settings:
export VMSHED_TEST_TIMEOUT=$[ 3*86400 ]s
export DRBD_TESTS_SUB_DIR=tests_endurance
export ENDURANCE_RUNTIME=$[ 3*60 ]
export VMSHED_TEST_SELECTION=all

# is set in .gitlab-ci.yml
export WINDRBD_VERSION
echo "WinDRBD version is $WINDRBD_VERSION ..."

export LINBIT_DOCKER_REGISTRY=registry.at.linbit.com
export DRBD_TEST_DOCKER_IMAGE=$LINBIT_DOCKER_REGISTRY/drbd9-tests
export DRBD_VERSION=9.2.21
export DRBD_UTILS_VERSION=9.0.0.latest-*
export PULL_WINDOWS_ONLY=true
export LINBIT_CI_MAX_CPUS=5

export VIRTER_TIME_SSH_PING_COUNT=600
export VIRTER_TIME_SHUTDOWN_TIMEOUT=300s

time ./virter/run-test.sh --variant=windows --set env.ENDURANCE_RUNTIME=$ENDURANCE_RUNTIME
# time ./virter/run-test.sh --variant=windows --repeats=3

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
