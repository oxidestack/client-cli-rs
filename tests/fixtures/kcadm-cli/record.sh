#!/bin/sh
# Records what the oracle's kcadm.sh (quay.io/keycloak/keycloak:26.5.3, arm64) prints for every case in cases.tsv:
#   docker run --rm -i --name keycloak-rs-0579-record -v "$PWD":/w:ro --entrypoint /bin/sh \
#     quay.io/keycloak/keycloak:26.5.3 /w/record.sh > record.out
# A case line is tab-separated: the name, then `env:K=V` / `pre:<case>` tokens, then kcadm's arguments. Each case runs
# in a fresh working directory holding `ts.jks` (any regular file: `config truststore` only checks that it is one),
# with stdin from /dev/null and no terminal. Sections (`@@ <case>.<part>`): exit code, base64 of stdout and stderr,
# base64 of `c.config` and of the default config file when the case left one.
K=/opt/keycloak/bin/kcadm.sh
TAB=$(printf '\t')
HOMECFG=$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *user.home = //p')/.keycloak/kcadm.config
echo "@@ meta.user-home"
dirname "$(dirname "$HOMECFG")"
echo "@@ meta.java"
java -version 2>&1 | head -1

runcase() { # $1 = case line; runs it in the current directory
  OLDIFS=$IFS; IFS=$TAB; set -- $1; IFS=$OLDIFS
  shift
  envs=""
  while [ $# -gt 0 ]; do
    case "$1" in
      env:*) envs="$envs ${1#env:}"; shift ;;
      pre:*) runcase "$(grep "^${1#pre:}$TAB" /w/cases.tsv)" >/dev/null 2>&1; shift ;;
      *) break ;;
    esac
  done
  env $envs "$K" "$@" </dev/null >/tmp/o 2>/tmp/e
  echo $? >/tmp/x
}

while IFS= read -r line; do
  [ -z "$line" ] && continue
  name=${line%%"$TAB"*}
  [ "$name" = "$line" ] && line="$line$TAB"
  rm -rf /tmp/w "$(dirname "$HOMECFG")"; mkdir -p /tmp/w; cd /tmp/w
  printf 'not a keystore\n' > ts.jks
  runcase "$line"
  echo "@@ $name.exit"; cat /tmp/x
  echo "@@ $name.stdout"; base64 -w0 /tmp/o; echo
  echo "@@ $name.stderr"; base64 -w0 /tmp/e; echo
  if [ -f c.config ]; then echo "@@ $name.config"; base64 -w0 c.config; echo; fi
  if [ -f "$HOMECFG" ]; then echo "@@ $name.default-config"; base64 -w0 "$HOMECFG"; echo; fi
  cd /
done < /w/cases.tsv
echo "@@ end"
