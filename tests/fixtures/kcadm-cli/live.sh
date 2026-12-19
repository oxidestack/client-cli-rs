# config credentials against a live oracle: run once with the oracle's kcadm (server http://localhost:8080, in a
# container sharing the oracle's network namespace) -> live.out, and once with the port's binary, then diff.
#   sh live.sh <kcadm> <server> <empty working dir>
K=$1; S=$2; cd $3
r() { "$K" "$@" >o 2>e; echo "exit=$?"; echo "out: $(cat o)"; echo "err: $(cat e)"; }
r config credentials --server $S --realm master --user admin --password admin --config c.config
r config credentials --status --config c.config
r config credentials --server $S --realm master --user admin --password wrong --config d.config
r config credentials --server $S --realm nosuch --user admin --password admin --config d.config
KC_CLI_PASSWORD=admin r config credentials --server $S --realm master --user admin --config e.config
r config credentials --status --config e.config
sed 's/"expiresAt" : [0-9]*/"expiresAt" : 0/' c.config > f.config
r config credentials --status --config f.config
